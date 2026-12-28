/**
 * Cloudflare IP Lists Adapter
 */

import logger from '../utils/logger.js';

// Counts real requests made to the Cloudflare API for one worker's tick
export const requestCounts = {
	cloudflareApi: 0,
	cloudflareApiByEndpoint: {
		findIpListByName: 0,
		addListItems: 0,
		removeListItems: 0,
		replaceListItems: 0,
		getListItems: 0,
		pollBulkOperation: 0,
	},
};

export function resetRequestCounts() {
	requestCounts.cloudflareApi = 0;
	for (const key of Object.keys(requestCounts.cloudflareApiByEndpoint)) {
		requestCounts.cloudflareApiByEndpoint[key] = 0;
	}
}

/**
 * fetch-wrapper that counts every call toward an API endpoint
 * @param {string} endpoint - key into requestCounts.cloudflareApiByEndpoint
 */
async function trackedFetch(endpoint, url, init) {
	requestCounts.cloudflareApi++;
	requestCounts.cloudflareApiByEndpoint[endpoint] = (requestCounts.cloudflareApiByEndpoint[endpoint] ?? 0) + 1;
	return fetch(url, init);
}

const BACKOFF_IPLIST_UNTIL_KEY = 'BACKOFF_IPLIST_UNTIL';
const WARMED_SYNC_FAIL_COUNT_KEY = 'WARMED_SYNC_FAIL_COUNT';
const SYNC_ON_NEXT_TRIGGER_KEY = 'SYNC_ON_NEXT_TRIGGER';

const MAX_ITEMS_PER_LIST = 300000;
const MAX_LIST_ITEMS_ATTEMPTS = 3;

const BULK_POLL_INTERVAL_MS = 1000;
const BULK_POLL_TIMEOUT_MS = 120000;

const EXPIRED_CURSOR_ERROR_CODE = 10027;

/**
 * Error thrown by list-mutating calls on an HTTP failure
 */
export class CloudflareApiError extends Error {
	constructor(message, { status, retryAfterSeconds, body }) {
		super(message);
		this.name = 'CloudflareApiError';
		this.status = status;
		this.retryAfterSeconds = retryAfterSeconds;
		this.body = body;
	}
}

/**
 * @param {Response} response
 * @returns {Promise<never>}
 */
async function throwApiError(message, response) {
	const body = await response.text();
	const retryAfterHeader = response.headers.get('retry-after');
	const retryAfterSeconds =
		response.status === 429 && retryAfterHeader !== null ? parseInt(retryAfterHeader, 10) : undefined;
	throw new CloudflareApiError(`${message}: ${response.status} ${body}`, {
		status: response.status,
		retryAfterSeconds,
		body,
	});
}

function buildApiHeaders(apiToken) {
	return {
		'Authorization': `Bearer ${apiToken}`,
		'Content-Type': 'application/json',
	};
}

/**
 * Find the single IP List this worker manages, by its exact name. 
 * Returns name and itemCount
 * @param {string} accountId
 * @param {string} apiToken
 * @param {string} name
 * @returns {Promise<{id: string, name: string, numItems: number} | null>}
 */
export async function findIpListByName(accountId, apiToken, name) {
	const url = `https://api.cloudflare.com/client/v4/accounts/${accountId}/rules/lists`;
	const response = await trackedFetch('findIpListByName', url, { method: 'GET', headers: buildApiHeaders(apiToken) });

	if (!response.ok) {
		await throwApiError('Failed to list IP Lists', response);
	}

	const data = await response.json();
	const list = (data.result || []).find((l) => l.kind === 'ip' && l.name === name);

	if (!list) {
		logger.debug(`IP list "${name}" not found`);
		return null;
	}

	return { id: list.id, name: list.name, numItems: list.num_items ?? 0 };
}

/**
 * @param {Response} response
 * @returns {Promise<boolean>} true if the response body is Cloudflare's
 *   "invalid or expired cursor" error
 */
async function isExpiredCursorError(response) {
	const clone = response.clone();
	try {
		const data = await clone.json();
		return (data.errors || []).some((e) => e.code === EXPIRED_CURSOR_ERROR_CODE);
	} catch {
		return false;
	}
}

class ExpiredCursorError extends Error {}

/**
 * Retrieves all items from given list
 * !! MAX per page supported by API is 500, DO NOT CHANGE
 * @param {string} accountId
 * @param {string} apiToken
 * @param {string} listId
 * @returns {Promise<Map<string, string>>} ip -> Cloudflare item id
 */
export async function getListItems(accountId, apiToken, listId) {
	const items = new Map();
	let cursor = null;

	do {
		const url = new URL(`https://api.cloudflare.com/client/v4/accounts/${accountId}/rules/lists/${listId}/items`);
		// Cloudflare's documented max per_page for this endpoint is 500;
		url.searchParams.set('per_page', '500');
		if (cursor) url.searchParams.set('cursor', cursor);

		const response = await trackedFetch('getListItems', url, { method: 'GET', headers: buildApiHeaders(apiToken) });
		if (!response.ok) {
			if (await isExpiredCursorError(response)) {
				throw new ExpiredCursorError();
			}
			await throwApiError(`Failed to read items for list ${listId}`, response);
		}

		const data = await response.json();
		for (const item of data.result || []) {
			items.set(item.ip, item.id);
		}

		// Cloudflare documents this as result_info.cursors.after; 
		// keep checking the older/undocumented result_info.cursor too, just in case
		cursor = data.result_info?.cursors?.after || data.result_info?.cursor || null;
	} while (cursor);

	return items;
}

/**
 * Append items to a list on Cloudflare
 *  Poll the resulting bulk operation until it completes.
 *  Cloudflare allows only one pending bulk operation per account.
 * @param {string} accountId
 * @param {string} apiToken
 * @param {string} listId
 * @param {string[]} ips
 */
export async function addListItems(accountId, apiToken, listId, ips) {
	if (ips.length === 0) return;

	const url = `https://api.cloudflare.com/client/v4/accounts/${accountId}/rules/lists/${listId}/items`;

	const response = await trackedFetch('addListItems', url, {
		method: 'POST',
		headers: buildApiHeaders(apiToken),
		body: JSON.stringify(ips.map((ip) => ({ ip }))),
	});

	if (!response.ok) {
		await throwApiError(`Failed to add items to list ${listId}`, response);
	}

	const data = await response.json();
	const operationId = data.result?.operation_id;
	if (operationId) {
		await pollBulkOperation(accountId, apiToken, operationId);
	}
}

/**
 * Remove items from a list by Cloudflare item id
 *  Poll the resulting bulk operation until it completes.
 *  Cloudflare allows only one pending bulk operation per account.
 * @param {string} accountId
 * @param {string} apiToken
 * @param {string} listId
 * @param {string[]} itemIds
 */
export async function removeListItems(accountId, apiToken, listId, itemIds) {
	if (itemIds.length === 0) return;

	const url = `https://api.cloudflare.com/client/v4/accounts/${accountId}/rules/lists/${listId}/items`;

	const response = await trackedFetch('removeListItems', url, {
		method: 'DELETE',
		headers: buildApiHeaders(apiToken),
		body: JSON.stringify({ items: itemIds.map((id) => ({ id })) }),
	});

	if (!response.ok) {
		await throwApiError(`Failed to remove items from list ${listId}`, response);
	}

	const data = await response.json();
	const operationId = data.result?.operation_id;
	if (operationId) {
		await pollBulkOperation(accountId, apiToken, operationId);
	}
}

/**
 * Full ip list replace
 *  Poll the resulting bulk operation until it completes.
 *  Cloudflare allows only one pending bulk operation per account.
 * @param {string} accountId
 * @param {string} apiToken
 * @param {string} listId
 * @param {string[]} ips - the list's full desired membership after this call
 */
export async function replaceListItems(accountId, apiToken, listId, ips) {
	const url = `https://api.cloudflare.com/client/v4/accounts/${accountId}/rules/lists/${listId}/items`;

	const response = await trackedFetch('replaceListItems', url, {
		method: 'PUT',
		headers: buildApiHeaders(apiToken),
		body: JSON.stringify(ips.map((ip) => ({ ip }))),
	});

	if (!response.ok) {
		await throwApiError(`Failed to replace items on list ${listId}`, response);
	}

	const data = await response.json();
	const operationId = data.result?.operation_id;
	if (operationId) {
		await pollBulkOperation(accountId, apiToken, operationId);
	}
}

/**
 * Poll a bulk-operation status endpoint until it completes or fails.
 * @param {string} accountId
 * @param {string} apiToken
 * @param {string} operationId
 */
async function pollBulkOperation(accountId, apiToken, operationId) {
	const url = `https://api.cloudflare.com/client/v4/accounts/${accountId}/rules/lists/bulk_operations/${operationId}`;
	const deadline = Date.now() + BULK_POLL_TIMEOUT_MS;

	while (Date.now() < deadline) {
		const response = await trackedFetch('pollBulkOperation', url, { method: 'GET', headers: buildApiHeaders(apiToken) });
		if (!response.ok) {
			await throwApiError(`Failed to poll bulk operation ${operationId}`, response);
		}

		const data = await response.json();
		const status = data.result?.status;

		if (status === 'completed') {
			return;
		}
		if (status === 'failed') {
			throw new Error(`Bulk operation ${operationId} failed: ${data.result?.error || 'unknown error'}`);
		}

		await new Promise((resolve) => setTimeout(resolve, BULK_POLL_INTERVAL_MS));
	}

	throw new Error(`Timed out waiting for bulk operation ${operationId} to complete`);
}

/**
 * Read the current IP-list backoff deadline, if any.
 * @param {KVNamespace} kvNamespace
 * @returns {Promise<Date | null>} null if there's no active backoff
 */
export async function getIpListBackoffUntil(kvNamespace) {
	const raw = await kvNamespace.get(BACKOFF_IPLIST_UNTIL_KEY);
	if (!raw) return null;

	const until = new Date(raw);
	if (Number.isNaN(until.getTime())) return null;

	return until;
}

/**
 * @param {KVNamespace} kvNamespace
 * @param {number} hours
 */
export async function setIpListBackoffHours(kvNamespace, hours) {
	const until = new Date(Date.now() + hours * 60 * 60 * 1000);
	await kvNamespace.put(BACKOFF_IPLIST_UNTIL_KEY, until.toISOString());
}

/**
 * @param {KVNamespace} kvNamespace
 * @returns {Promise<number>} the counter's new value
 */
export async function incrementWarmedSyncFailCount(kvNamespace) {
	const current = parseInt((await kvNamespace.get(WARMED_SYNC_FAIL_COUNT_KEY)) || '0', 10);
	const next = (Number.isNaN(current) ? 0 : current) + 1;
	await kvNamespace.put(WARMED_SYNC_FAIL_COUNT_KEY, String(next));
	return next;
}

/**
 * @param {KVNamespace} kvNamespace
 */
export async function resetWarmedSyncFailCount(kvNamespace) {
	await kvNamespace.delete(WARMED_SYNC_FAIL_COUNT_KEY);
}

/**
 * @param {KVNamespace} kvNamespace
 * @returns {Promise<boolean>}
 */
export async function isManualResyncRequested(kvNamespace) {
	const value = await kvNamespace.get(SYNC_ON_NEXT_TRIGGER_KEY);
	return value === 'true';
}

/**
 * @param {KVNamespace} kvNamespace
 */
export async function clearManualResyncRequest(kvNamespace) {
	await kvNamespace.put(SYNC_ON_NEXT_TRIGGER_KEY, 'false');
}

export { MAX_ITEMS_PER_LIST };
