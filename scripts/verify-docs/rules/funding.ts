/**
 * pkinative — funding rule
 * ========================
 * `funding`: the ways to fund the project are named in five places — GitHub's
 * Sponsor button, `npm fund`, the README, SUPPORT.md and the fundingjson.org
 * manifest — and a reader who pays through one of them cannot be corrected
 * afterwards. The rule holds the five to the same channels and to one Bitcoin
 * address whose bech32 checksum holds (`scripts/lib/funding.ts`), as
 * pkinative-cli and pkinative-mcp hold theirs.
 *
 * @module scripts/verify-docs/rules/funding
 */

import { checkFunding } from '../../lib/funding.js';
import { error, readJson, type Rule } from '../context.js';

const funding: Rule = {
    id: 'funding',
    summary: '.github/FUNDING.yml, package.json, README.md, SUPPORT.md and funding.json name the same funding channels and one Bitcoin address, whose bech32 checksum holds',
    check(ctx) {
        const pkg = readJson<{ funding?: unknown }>(ctx, 'package.json');
        if ('finding' in pkg) return [pkg.finding];
        return checkFunding({
            fundingYml: ctx.read('.github/FUNDING.yml') ?? '',
            packageFunding: pkg.value.funding,
            readme: ctx.read('README.md') ?? '',
            support: ctx.read('SUPPORT.md') ?? '',
            fundingJson: ctx.read('funding.json') ?? '',
        }).map((f) => error(f.file, f.message));
    },
};

export const FUNDING_RULES: readonly Rule[] = [funding];
