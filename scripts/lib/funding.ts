/**
 * pkinative — the funding channels, checked
 * =========================================
 * The ways to fund the project agree in the six places a reader or a tool
 * looks, and the one Bitcoin address is the same everywhere and passes its
 * bech32 checksum. Ported from pkinative-cli and pkinative-mcp, which hold
 * the same address the same way; the channel links of SUPPORT.md, of
 * funding.json and of the landing page are held here as well.
 *
 *   .github/FUNDING.yml   GitHub's Sponsor button
 *   package.json funding  npm fund, and the npm package page
 *   README.md             the repository's front page and the npm page
 *   SUPPORT.md            "### Bitcoin": the address and its BIP-21 URI
 *   funding.json          the fundingjson.org manifest
 *   docs/index.html       the landing page of pkinative.dev
 *
 * @module scripts/lib/funding
 */

import { decodeSegwitAddress } from './bech32.js';

export const SPONSORS = 'https://github.com/sponsors/Nizoka';
export const PLIKA = 'https://plika.app';
export const BITCOIN_ANCHOR = 'https://github.com/Nizoka/pkinative/blob/main/SUPPORT.md#bitcoin';

/** The text of the six files, as the rule reads them. */
export interface FundingInputs {
    readonly fundingYml: string;
    readonly packageFunding: unknown;
    readonly readme: string;
    readonly support: string;
    readonly fundingJson: string;
    readonly landing: string;
}

/** One disagreement, attributed to the file to fix. */
export interface FundingFinding {
    readonly file: string;
    readonly message: string;
}

const ADDRESS = /\b(?:bc|tb)1[02-9ac-hj-np-z]{6,87}\b/gi;

/**
 * Check that the six files name the same channels and one valid address.
 *
 * @param input - The text of the six files.
 * @returns Every disagreement; empty when they agree.
 */
export function checkFunding(input: FundingInputs): FundingFinding[] {
    const out: FundingFinding[] = [];
    const found = new Map<string, string[]>();
    for (const [file, text] of [['README.md', input.readme], ['SUPPORT.md', input.support], ['funding.json', input.fundingJson]] as const) {
        const addresses = new Set(text.match(ADDRESS) ?? []);
        if (addresses.size === 0) out.push({ file, message: 'names no Bitcoin address' });
        for (const a of addresses) found.set(a, [...(found.get(a) ?? []), file]);
    }
    if (found.size > 1) out.push({ file: 'SUPPORT.md', message: `the Bitcoin address differs between files: ${[...found].map(([a, f]) => `${a} (${f.join(', ')})`).join('; ')}` });
    for (const [address, files] of found) {
        const file = files[0] ?? 'SUPPORT.md';
        const decoded = decodeSegwitAddress(address);
        if (typeof decoded === 'string') out.push({ file, message: `${address}: not a valid SegWit address (${decoded})` });
        else if (decoded.hrp !== 'bc') out.push({ file, message: `${address}: not a mainnet address` });
        if (!input.support.includes(`bitcoin:${address}`)) out.push({ file: 'SUPPORT.md', message: `gives no BIP-21 URI bitcoin:${address}` });
    }
    if (!/^### Bitcoin$/m.test(input.support)) out.push({ file: 'SUPPORT.md', message: 'has no "### Bitcoin" section, the anchor FUNDING.yml and package.json link to' });
    for (const url of [SPONSORS.replace('https://github.com/sponsors/', 'github: '), PLIKA, BITCOIN_ANCHOR]) {
        if (!input.fundingYml.includes(url)) out.push({ file: '.github/FUNDING.yml', message: `does not name ${url}` });
    }
    const urls = Array.isArray(input.packageFunding) ? input.packageFunding.map((f: { url?: unknown }) => f.url) : [];
    for (const url of [SPONSORS, PLIKA, BITCOIN_ANCHOR]) {
        if (!urls.includes(url)) out.push({ file: 'package.json', message: `funding does not list ${url}` });
        if (url !== BITCOIN_ANCHOR && !input.readme.includes(url)) out.push({ file: 'README.md', message: `does not link ${url}` });
        if (url !== BITCOIN_ANCHOR && !input.support.includes(url)) out.push({ file: 'SUPPORT.md', message: `does not link ${url}` });
        if (!input.landing.includes(url)) out.push({ file: 'docs/index.html', message: `does not link ${url}` });
    }
    // A Plika licence is a purchase, not a channel of the manifest: only the sponsors page is required there,
    // as the exact address of one channel — the manifest is read as JSON, not searched as text.
    if (!channelAddresses(input.fundingJson).some((address) => address === SPONSORS)) out.push({ file: 'funding.json', message: `does not name ${SPONSORS}` });
    return out;
}

/** The `funding.channels[].address` values of a fundingjson.org manifest; none when it is not one. */
function channelAddresses(manifest: string): unknown[] {
    try {
        const channels = (JSON.parse(manifest) as { funding?: { channels?: unknown } } | null)?.funding?.channels;
        return Array.isArray(channels) ? channels.map((channel: { address?: unknown } | null) => channel?.address) : [];
    } catch {
        return [];
    }
}
