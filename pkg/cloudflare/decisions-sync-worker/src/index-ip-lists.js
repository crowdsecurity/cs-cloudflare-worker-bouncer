/**
 * CrowdSec Decisions Sync Worker — IP Lists target
 * Periodically fetches security decisions from CrowdSec LAPI and syncs
 * 'ip'/'range' scoped decisions into a single Cloudflare IP List (used for L3/4 firewall-rule bouncing).
 */

import logger from './utils/logger.js';
import { needWarmUp, markAsWarmed, fetchDecisionsStream } from './core/decision-fetcher.js';
import { runScheduledSync } from './core/sync-runner.js';
import { filterIpListScopes } from './core/ip-list-processor.js';
import { diffIpList } from './core/ip-list-reconciler.js';
import {
	findIpListByName,
	getListItems,
	addListItems,
	removeListItems,
	replaceListItems,
	getIpListBackoffUntil,
	setIpListBackoffHours,
	clearIpListBackoff,
	incrementWarmedSyncFailCount,
	resetWarmedSyncFailCount,
	isManualResyncRequested,
	clearManualResyncRequest,
	MAX_ITEMS_PER_LIST,
	CloudflareApiError,
	requestCounts,
	resetRequestCounts,
} from './adapters/cloudflare-ip-lists.js';

// Fixed pause applied after every startup (full-replace) tick, win or lose —
// so a failing startup (list lookup or PUT) can't be retried in a tight loop
// either — and also after any 429 (rate limit/quota exceeded) from a warmed
// or manual-resync mutation, instead of trusting Cloudflare's own
// Retry-After value, which is typically far shorter than this and not a
// reliable signal for this account's actual rate-limit window.
const IP_LIST_BACKOFF_HOURS = 25;
const USER_AGENT = 'cloudflare-list-sync-worker/v1.0.0';

/**
 * Resolve the single IP list this worker manages, by its exact IP_LIST_NAME.
 * @param {import('./types.js').CrowdSecEnv} env
 * @param {string} name
 * @returns {Promise<{id: string, name: string, numItems: number} | null>}
 */
async function resolveManagedList(env, name) {
	return findIpListByName(env.CF_ACCOUNT_ID, env.CF_API_TOKEN, name);
}

/**
 * Startup tick: 
 *  - Always a full LAPI pull
 *  - PUT whole list (capped) into the single managed list
 *  - On success, flag warmed up + Flag a 25h backoff timer to avoid rate limiting
 *    - The warmed up sync will take over
 * @param {import('./types.js').CrowdSecEnv} env
 * @param {import('./types.js').DecisionStreamResponse} decisions
 * @returns {Promise<boolean>}
 */
async function syncToIpListStartup(env, decisions) {
	logger.info('Starting IP list sync (startup: full replace)...');
	resetRequestCounts();

	const listName = env.IP_LIST_NAME;
	const maxItemsPerList = env.IP_LIST_MAX_ITEMS_PER_LIST ? parseInt(env.IP_LIST_MAX_ITEMS_PER_LIST, 10) : MAX_ITEMS_PER_LIST;

	try {
		// Dedupe: LAPI can emit multiple decisions for the same IP (different
		// scenarios/origins), which would otherwise inflate the list and the
		// truncation count for no reason.
		const allIps = [...new Set(filterIpListScopes(decisions.new).map((d) => d.value))];

		const list = await resolveManagedList(env, listName);
		if (!list) {
			logger.error(`No IP List named "${listName}" found; pausing ${IP_LIST_BACKOFF_HOURS}h before retrying`);
			await setIpListBackoffHours(env.CROWDSECCFBOUNCERNS, IP_LIST_BACKOFF_HOURS);
			return false;
		}

		let ipsToPush = allIps;
		if (allIps.length > maxItemsPerList) {
			const truncatedCount = allIps.length - maxItemsPerList;
			logger.error(
				`Active decisions (${allIps.length}) exceed IP_LIST_MAX_ITEMS_PER_LIST (${maxItemsPerList}); truncating — ${truncatedCount} IP(s) will NOT be in list ${list.name} this tick`,
				{ list: list.name, totalDecisions: allIps.length, maxItemsPerList, truncatedCount }
			);
			ipsToPush = allIps.slice(0, maxItemsPerList);
		}

		logger.info(`Replacing IP list ${list.name} entirely...`, {
			list: list.name,
			size: ipsToPush.length,
			max: maxItemsPerList,
		});
		await replaceListItems(env.CF_ACCOUNT_ID, env.CF_API_TOKEN, list.id, ipsToPush);

		await markAsWarmed(env.CROWDSECCFBOUNCERNS);
		logger.info('IP list startup sync completed successfully', { list: list.name, size: ipsToPush.length });
		return true;
	} catch (e) {
		return handleIpListError(env, e, 'replacing the IP list on startup');
	} finally {
		// A startup cycle is a fresh start regardless of outcome — any
		// consecutive-warmed-failure streak it may be recovering from no
		// longer applies either way.
		await resetWarmedSyncFailCount(env.CROWDSECCFBOUNCERNS);
		// Win or lose, pace the next IP-list action 25h out — a failed
		// startup leaves WARMED_UP false, so it just retries as a startup
		// again once the pause clears.
		await setIpListBackoffHours(env.CROWDSECCFBOUNCERNS, IP_LIST_BACKOFF_HOURS);
		logger.info('IP list startup sync request tally', {
			cloudflareApiRequests: requestCounts.cloudflareApi,
			cloudflareApiByEndpoint: { ...requestCounts.cloudflareApiByEndpoint },
		});
	}
}

/**
 * Warmed (incremental) tick: decisions.new/decisions.deleted are a delta.
 * Adds go via plain POST, removes via plain DELETE (never a full-replace
 * PUT) — item ids for removes are resolved by reading the list's current
 * contents first, only when there's actually something to delete.
 * @param {import('./types.js').CrowdSecEnv} env
 * @param {import('./types.js').DecisionStreamResponse} decisions
 * @returns {Promise<boolean>}
 */
async function syncToIpListWarmed(env, decisions) {
	logger.info('Starting IP list sync (warmed: add/remove)...');
	resetRequestCounts();

	const listName = env.IP_LIST_NAME;
	const maxItemsPerList = env.IP_LIST_MAX_ITEMS_PER_LIST ? parseInt(env.IP_LIST_MAX_ITEMS_PER_LIST, 10) : MAX_ITEMS_PER_LIST;

	const newIps = [...new Set(filterIpListScopes(decisions.new).map((d) => d.value))];
	const deletedIps = [...new Set(filterIpListScopes(decisions.deleted).map((d) => d.value))];

	if (newIps.length === 0 && deletedIps.length === 0) {
		logger.info('No ip/range-scoped decisions this tick; nothing to do');
		return true;
	}

	try {
		const list = await resolveManagedList(env, listName);
		if (!list) {
			logger.warn(`No IP List named "${listName}" found; skipping this tick (${newIps.length} add(s), ${deletedIps.length} removal(s) not applied)`);
			return true;
		}

		let itemIdByIp = new Map();
		if (deletedIps.length > 0) {
			try {
				itemIdByIp = await getListItems(env.CF_ACCOUNT_ID, env.CF_API_TOKEN, list.id);
			} catch (e) {
				return handleIpListError(env, e, `reading current items of list ${list.name} before removals`, { countsAsWarmedFailure: true });
			}
		}
		const itemIdsToRemove = deletedIps.map((ip) => itemIdByIp.get(ip)).filter((id) => id !== undefined);
		const notListed = deletedIps.length - itemIdsToRemove.length;
		if (notListed > 0) {
			logger.warn(`${notListed} IP(s) reported as expired were not found in list ${list.name}; nothing to remove for them`, { list: list.name });
		}

		// Clamp adds against the list's own live size (net of this tick's
		// removals) so a tick can never push the real list over
		// maxItemsPerList. Anything clamped off is simply not added this
		// tick — there's no local queue to retry it from later, so it's
		// lost until the next startup pull picks it back up.
		const sizeAfterDeletes = Math.max(0, list.numItems - itemIdsToRemove.length);
		const available = Math.max(0, maxItemsPerList - sizeAfterDeletes);
		let ipsToAdd = newIps;
		if (ipsToAdd.length > available) {
			const droppedCount = ipsToAdd.length - available;
			logger.error(
				`List ${list.name} has no room for ${droppedCount} of ${ipsToAdd.length} new IP(s) (maxItemsPerList=${maxItemsPerList}); they will NOT be added this tick and won't be retried until the next startup pull`,
				{ list: list.name, planned: ipsToAdd.length, available, dropped: droppedCount }
			);
			ipsToAdd = ipsToAdd.slice(0, available);
		}

		// Alternate delete/add order by day parity — a diagnostic for
		// suspected Cloudflare rate-limit starvation: if one op eats the
		// tick's rate-limit budget (or the account's single pending-bulk-
		// operation slot) before the other runs, the other never happens on
		// a day where it always goes second. Alternating lets us see
		// whether the order correlates with that pattern.
		const performAddFirst = new Date().getUTCDate() % 2 === 0;
		logger.info(`Updating IP list ${list.name} via add/remove...`, {
			list: list.name,
			added: ipsToAdd.length,
			removed: itemIdsToRemove.length,
			order: performAddFirst ? 'add-then-delete' : 'delete-then-add',
		});

		let addedCount = 0;
		let removedCount = 0;
		try {
			const doAdd = async () => {
				await addListItems(env.CF_ACCOUNT_ID, env.CF_API_TOKEN, list.id, ipsToAdd);
				addedCount = ipsToAdd.length;
			};
			const doRemove = async () => {
				await removeListItems(env.CF_ACCOUNT_ID, env.CF_API_TOKEN, list.id, itemIdsToRemove);
				removedCount = itemIdsToRemove.length;
			};
			if (performAddFirst) {
				await doAdd();
				await doRemove();
			} else {
				await doRemove();
				await doAdd();
			}
		} catch (e) {
			const remainingAdds = ipsToAdd.length - addedCount;
			const remainingRemoves = itemIdsToRemove.length - removedCount;
			logger.error(`Failed partway through updating list ${list.name}; ${remainingAdds} add(s) and ${remainingRemoves} removal(s) did not complete this tick`, {
				list: list.name,
				added: addedCount,
				removed: removedCount,
				remainingAdds,
				remainingRemoves,
			});
			return handleIpListError(env, e, `updating IP list ${list.name} (add/remove)`, { countsAsWarmedFailure: true });
		}

		await clearIpListBackoff(env.CROWDSECCFBOUNCERNS);
		await resetWarmedSyncFailCount(env.CROWDSECCFBOUNCERNS);
		logger.info(`IP list ${list.name} updated successfully`, { list: list.name, added: addedCount, removed: removedCount });
		return true;
	} finally {
		logger.info('IP list warmed sync request tally', {
			cloudflareApiRequests: requestCounts.cloudflareApi,
			cloudflareApiByEndpoint: { ...requestCounts.cloudflareApiByEndpoint },
		});
	}
}

/**
 * Manual resync: triggered by an operator setting SYNC_ON_NEXT_TRIGGER=true
 * in KV. Does its own full LAPI startup pull, reads the managed list's
 * current membership, diffs the two, and applies the result for real via
 * plain add/remove (never a full-replace PUT) — unlike syncToIpListStartup,
 * this only touches what's actually different. One-off: the caller clears
 * SYNC_ON_NEXT_TRIGGER right away regardless of outcome, so this never
 * retries on its own — the operator has to ask again.
 * @param {import('./types.js').CrowdSecEnv} env
 * @returns {Promise<boolean>}
 */
async function runManualResync(env) {
	logger.info('Starting manual IP list resync (operator-triggered diff)...');
	resetRequestCounts();

	const listName = env.IP_LIST_NAME;
	const maxItemsPerList = env.IP_LIST_MAX_ITEMS_PER_LIST ? parseInt(env.IP_LIST_MAX_ITEMS_PER_LIST, 10) : MAX_ITEMS_PER_LIST;

	try {
		const list = await resolveManagedList(env, listName);
		if (!list) {
			logger.error(`Manual resync: no IP List named "${listName}" found; nothing to do`);
			return false;
		}

		const currentItems = await getListItems(env.CF_ACCOUNT_ID, env.CF_API_TOKEN, list.id);

		const lapiUrl = env.LAPI_URL.replace(/\/$/, '');
		const decisions = await fetchDecisionsStream(lapiUrl, env.LAPI_KEY, { startup: true, userAgent: USER_AGENT });
		const desiredIps = [...new Set(filterIpListScopes(decisions.new).map((d) => d.value))];

		const { toAdd: allToAdd, toRemove } = diffIpList(desiredIps, currentItems);

		// Same cap as the other sync paths: never push the real list over
		// maxItemsPerList. Anything clamped off simply isn't added this run.
		const sizeAfterRemoves = Math.max(0, currentItems.size - toRemove.length);
		const available = Math.max(0, maxItemsPerList - sizeAfterRemoves);
		let toAdd = allToAdd;
		if (toAdd.length > available) {
			const droppedCount = toAdd.length - available;
			logger.error(
				`Manual resync: list ${list.name} has no room for ${droppedCount} of ${toAdd.length} IP(s) to add (maxItemsPerList=${maxItemsPerList}); they will NOT be added this run`,
				{ list: list.name, planned: toAdd.length, available, dropped: droppedCount }
			);
			toAdd = toAdd.slice(0, available);
		}

		logger.info(`Manual resync: applying diff for list ${list.name}...`, {
			list: list.name,
			currentItems: currentItems.size,
			desiredIps: desiredIps.length,
			toAdd: toAdd.length,
			toRemove: toRemove.length,
		});

		let addedCount = 0;
		let removedCount = 0;
		try {
			await addListItems(env.CF_ACCOUNT_ID, env.CF_API_TOKEN, list.id, toAdd);
			addedCount = toAdd.length;
			await removeListItems(env.CF_ACCOUNT_ID, env.CF_API_TOKEN, list.id, toRemove);
			removedCount = toRemove.length;
		} catch (e) {
			const remainingAdds = toAdd.length - addedCount;
			const remainingRemoves = toRemove.length - removedCount;
			logger.error(`Manual resync: failed partway through updating list ${list.name}; ${remainingAdds} add(s) and ${remainingRemoves} removal(s) did not complete`, {
				list: list.name,
				added: addedCount,
				removed: removedCount,
				remainingAdds,
				remainingRemoves,
			});
			return handleIpListError(env, e, `manual resync of list ${list.name} (add/remove)`);
		}

		await clearIpListBackoff(env.CROWDSECCFBOUNCERNS);
		await resetWarmedSyncFailCount(env.CROWDSECCFBOUNCERNS);
		logger.info(`Manual resync of list ${list.name} completed successfully`, { list: list.name, added: addedCount, removed: removedCount });
		return true;
	} catch (e) {
		return handleIpListError(env, e, 'manual resync (reading list or pulling LAPI)');
	} finally {
		logger.info('Manual resync request tally', {
			cloudflareApiRequests: requestCounts.cloudflareApi,
			cloudflareApiByEndpoint: { ...requestCounts.cloudflareApiByEndpoint },
		});
	}
}

/**
 * Shared handling for a failed IP list mutation: distinguish a rate limit
 * (which we back off for a fixed duration) from anything else (which we
 * can't reliably identify, so we just stop and retry next tick).
 * @param {import('./types.js').CrowdSecEnv} env
 * @param {unknown} e
 * @param {string} what - human-readable description of the failed operation
 * @param {{ countsAsWarmedFailure?: boolean }} [options] - set
 *   countsAsWarmedFailure when this failure happened inside a warmed-tick
 *   sync, so it's tallied in WARMED_SYNC_FAIL_COUNT for operators to monitor
 * @returns {Promise<false>}
 */
async function handleIpListError(env, e, what, options = {}) {
	if (e instanceof CloudflareApiError && e.status === 429) {
		// Cloudflare's own Retry-After is typically far shorter than what we
		// actually want here (a 429 on this account tends to mean the whole
		// rate-limit/quota window is blown, not just a few seconds of
		// burst) — use the same fixed pause as a startup tick instead of
		// trusting it.
		logger.warn(`Rate limited ${what}; backing off ${IP_LIST_BACKOFF_HOURS}h`, { retryAfterSeconds: e.retryAfterSeconds });
		await setIpListBackoffHours(env.CROWDSECCFBOUNCERNS, IP_LIST_BACKOFF_HOURS);
	} else {
		// Anything else (quota exceeded, malformed request, transient 5xx,
		// ...) — Cloudflare doesn't give us a reliable way to tell these apart
		// from the response alone, so stop for this run and retry next sync
		// rather than risk cascading failures.
		logger.error(`Failed ${what}; stopping IP list sync for this run`, {
			error: e instanceof Error ? e.message : String(e),
			status: e instanceof CloudflareApiError ? e.status : undefined,
			body: e instanceof CloudflareApiError ? e.body : undefined,
		});
	}
	if (options.countsAsWarmedFailure) {
		const failCount = await incrementWarmedSyncFailCount(env.CROWDSECCFBOUNCERNS);
		logger.warn(`Warmed sync has now failed ${failCount} consecutive time(s)`, { failCount });
	}
	return false;
}

/**
 * @param {ScheduledEvent} event
 * @param {import('./types.js').CrowdSecEnv} env
 * @param {ExecutionContext} _ctx
 */
async function scheduled(event, env, _ctx) {
	// Captured once per tick by shouldSkip (the first hook called) and read
	// again by runSync.
	let manualResyncRequested = false;

	await runScheduledSync(event, env, {
		userAgent: USER_AGENT,
		shouldSkip: async (env) => {
			// Backoff has max priority
			const ipListBackoffUntil = await getIpListBackoffUntil(env.CROWDSECCFBOUNCERNS);
			if (ipListBackoffUntil && ipListBackoffUntil > new Date()) {
				logger.warn('Waiting out a previous rate limit or post-startup pause; doing nothing this tick', {
					backoffUntil: ipListBackoffUntil.toISOString(),
				});
				return true;
			}

			manualResyncRequested = await isManualResyncRequested(env.CROWDSECCFBOUNCERNS);
			if (manualResyncRequested) {
				logger.info('Manual resync requested (SYNC_ON_NEXT_TRIGGER); running it now');
			}
			return false;
		},
		needStartUpFetch: async (env) => {
			// Resync has priority above startup fetch
			if (manualResyncRequested) return false;
			return needWarmUp(env.CROWDSECCFBOUNCERNS);
		},
		onResetRequested: async () => {
			// IP-list mode has nothing to proactively clear on RESET
			logger.info('RESET requested: next IP list tick will be a full startup pull (PUT replaces the list outright)');
		},
		runSync: async (env, decisions, needStartUpFetch) => {
			// Clear manual resync right away, we don't care if it works of fail.
			if (manualResyncRequested) {
				await clearManualResyncRequest(env.CROWDSECCFBOUNCERNS);
			}

			return manualResyncRequested
				? await runManualResync(env)
				: await (needStartUpFetch ? syncToIpListStartup(env, decisions) : syncToIpListWarmed(env, decisions));
		},
	});
}

export default { scheduled };
