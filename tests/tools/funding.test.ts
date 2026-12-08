import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { decodeSegwitAddress } from '../../scripts/lib/bech32.js';
import { checkFunding, type FundingInputs } from '../../scripts/lib/funding.js';

const ADDRESS = 'bc1q2yja00rn7rc2t4un667qsn0hld32dsapfh87rk';
const repo = (): FundingInputs => ({
    fundingYml: readFileSync('.github/FUNDING.yml', 'utf8'),
    packageFunding: (JSON.parse(readFileSync('package.json', 'utf8')) as { funding: unknown }).funding,
    readme: readFileSync('README.md', 'utf8'),
    support: readFileSync('SUPPORT.md', 'utf8'),
    fundingJson: readFileSync('funding.json', 'utf8'),
    landing: readFileSync('docs/index.html', 'utf8'),
});
const messages = (input: FundingInputs): string => checkFunding(input).map((f) => `${f.file}: ${f.message}`).join('\n');

describe('bech32', () => {
    it('should accept the BIP-173 and BIP-350 vectors and the project address', () => {
        expect(decodeSegwitAddress('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4')).toEqual({ hrp: 'bc', witnessVersion: 0, programLength: 20 });
        expect(decodeSegwitAddress('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0')).toEqual({ hrp: 'bc', witnessVersion: 1, programLength: 32 });
        expect(decodeSegwitAddress(ADDRESS)).toEqual({ hrp: 'bc', witnessVersion: 0, programLength: 20 });
    });

    it('should refuse one wrong character, a wrong alphabet, mixed case, a wrong prefix and a short string', () => {
        expect(decodeSegwitAddress(`${ADDRESS.slice(0, -1)}j`)).toBe('checksum mismatch');
        expect(decodeSegwitAddress(ADDRESS.replace('q2', 'qb'))).toMatch(/alphabet/);
        expect(decodeSegwitAddress('bc1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4')).toBe('mixed case');
        expect(decodeSegwitAddress('ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')).toMatch(/prefix/);
        expect(decodeSegwitAddress('bc1')).toMatch(/length/);
    });
});

describe('funding rule', () => {
    it('should hold for the repository', () => {
        expect(checkFunding(repo())).toEqual([]);
    });

    it('should catch a typo, a second address, a missing channel and a missing anchor', () => {
        const tree = repo();
        expect(messages({ ...tree, readme: tree.readme.replace(ADDRESS, `${ADDRESS.slice(0, -1)}j`) })).toMatch(/differs[\s\S]*checksum mismatch/);
        expect(messages({ ...tree, fundingJson: '{}' })).toContain('funding.json: names no Bitcoin address');
        expect(messages({ ...tree, fundingYml: 'github: Nizoka\n' })).toMatch(/FUNDING\.yml: does not name https:\/\/plika\.app/);
        expect(checkFunding({ ...tree, packageFunding: {} }).length).toBe(3);
        expect(messages({ ...tree, support: tree.support.replace('### Bitcoin', '### BTC') })).toMatch(/no "### Bitcoin" section/);
        expect(messages({ ...tree, support: tree.support.split(`bitcoin:${ADDRESS}`).join('') })).toMatch(/gives no BIP-21 URI/);
        expect(messages({ ...tree, readme: tree.readme.split('https://plika.app').join('') })).toMatch(/README\.md: does not link https:\/\/plika\.app/);
    });

    it('should hold the channel links of SUPPORT.md, funding.json and the landing page', () => {
        const tree = repo();
        const sponsors = 'https://github.com/sponsors/Nizoka';
        expect(messages({ ...tree, support: tree.support.split(sponsors).join('') })).toContain(`SUPPORT.md: does not link ${sponsors}`);
        expect(messages({ ...tree, fundingJson: tree.fundingJson.split(sponsors).join('') })).toContain(`funding.json: does not name ${sponsors}`);
        expect(checkFunding({ ...tree, landing: '' }).map((f) => f.file)).toEqual(['docs/index.html', 'docs/index.html', 'docs/index.html']);
    });
});
