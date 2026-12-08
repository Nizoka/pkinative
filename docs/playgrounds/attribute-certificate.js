/* ═══════════════════════════════════════════════════════════════
   pkinative.dev — a sample attribute certificate, assembled by hand

   pkinative reads an RFC 5755 attribute certificate
   (`parseAttributeCertificate`) and checks its signature
   (`verifyAttributeCertificateSignature`). It writes none: there is no
   attribute-certificate writer in the engine. A playground that wants
   one to read therefore assembles it here, TLV by TLV, from the
   engine's PUBLIC structural encoders — the same exports a caller gets
   from npm — and signs the acinfo with `crypto.subtle.sign`, using a
   key the page generated. Nothing in this file is an engine feature;
   it is what a caller writes for a structure the library does not
   model (recipes/attribute-certificate.ts does the same).

   The module is DEFINITIONS IMPLICIT TAGS (RFC 5755 Appendix B): a
   tagged SEQUENCE is re-tagged, a tagged CHOICE — a GeneralName — is
   wrapped in an explicit tag.

   What comes out is a well-formed v2 attribute certificate: a holder
   named by baseCertificateID, a v2Form issuer naming one
   directoryName, one role attribute, an authorityKeyIdentifier and a
   critical targetInformation. Well-formed is all it is: whether it is
   VALID is RFC 5755 section 5, which neither this file nor the engine
   decides.
   ═══════════════════════════════════════════════════════════════ */

const OID_ROLE = '2.5.4.72';
const OID_AUTHORITY_KEY_IDENTIFIER = '2.5.29.35';
const OID_TARGET_INFORMATION = '2.5.29.55';

const QUIET = { onDiagnostic() { /* the caller parses the result and reads its diagnostics */ } };

/** A big-endian unsigned integer, as the INTEGER an ECDSA-Sig-Value holds. */
function unsigned(bytes) {
    let value = 0n;
    for (const b of bytes) value = (value << 8n) | BigInt(b);
    return value;
}

/**
 * The signatureValue octets for a Web Crypto signature. ECDSA comes out of
 * `crypto.subtle.sign` as r ‖ s (IEEE P1363); X.509 structures carry the DER
 * ECDSA-Sig-Value, SEQUENCE { r INTEGER, s INTEGER } (RFC 3279 §2.2.3).
 * Ed25519 is carried as it is (RFC 8410 §6).
 */
async function sign(E, signingKey, data) {
    const { name, hash } = signingKey.algorithm;
    if (name === 'ECDSA') {
        const raw = new Uint8Array(await crypto.subtle.sign({ name, hash }, signingKey.key, data));
        const half = raw.length / 2;
        return E.encodeSequence([E.encodeInteger(unsigned(raw.subarray(0, half))), E.encodeInteger(unsigned(raw.subarray(half)))]);
    }
    if (name === 'Ed25519') return new Uint8Array(await crypto.subtle.sign({ name }, signingKey.key, data));
    throw new Error(`attribute-certificate.js signs with ECDSA or Ed25519, not ${String(name)}`);
}

/**
 * Assemble and sign one attribute certificate.
 *
 * @param E       The loaded pkinative namespace (`loadEngine().mod`, or the engine source in a Node check).
 * @param options
 *   `issuerCertificate`  DER of the AC issuer's public-key certificate: its subject becomes the v2Form issuer, its key identifier the authorityKeyIdentifier.
 *   `signingKey`         `{ key, algorithm }`, the engine's SigningKey shape, holding the issuer's private CryptoKey (ECDSA or Ed25519).
 *   `holderCertificate`  DER of the holder's public-key certificate: its issuer and serial become the baseCertificateID.
 *   `serialNumber`       The AC serial, a positive bigint.
 *   `notBefore`, `notAfter`  Epoch milliseconds; written as GeneralizedTime in whole seconds (RFC 5755 §4.2.6).
 *   `role`               The roleName URI (default `urn:example:role:operator`).
 *   `target`             The dNSName of the one server the AC is targeted at (default `server.example`).
 * @returns The DER of the attribute certificate.
 */
export async function buildAttributeCertificate(E, options) {
    const { issuerCertificate, signingKey, holderCertificate, serialNumber, notBefore, notAfter, role = 'urn:example:role:operator', target = 'server.example' } = options;
    const issuer = E.parseCertificate(issuerCertificate, QUIET);
    const holder = E.parseCertificate(holderCertificate, QUIET);
    const second = (ms) => Math.floor(ms / 1000) * 1000;

    // GeneralName alternatives: directoryName [4] wraps a Name (a CHOICE, so
    // the tag is explicit); the IA5String forms are re-tagged and stay primitive.
    const directoryName = (nameDer) => E.encodeExplicit(4, nameDer);
    const uri = (text) => E.encodeImplicit(6, E.encodeString('ia5', text));
    const dnsName = (text) => E.encodeImplicit(2, E.encodeString('ia5', text));

    const subjectKeyIdentifier = E.getExtension(issuer, 'subjectKeyIdentifier');
    const issuerKeyId = subjectKeyIdentifier ? subjectKeyIdentifier.keyIdentifier : E.computeKeyIdentifier(issuer.subjectPublicKeyInfo.publicKey.bytes);
    const signatureAlgorithm = E.encodeSignatureAlgorithm(signingKey);

    const acinfo = E.encodeSequence([
        E.encodeInteger(1), // v2 (§4.2.1)
        // Holder: baseCertificateID [0] IssuerSerial — the holder's certificate by issuer and serial (§4.2.2).
        E.encodeSequence([E.encodeImplicit(0, E.encodeSequence([E.encodeSequence([directoryName(holder.issuer.der)]), E.encodeInteger(holder.serialNumber.value)]))]),
        // AttCertIssuer: v2Form [0] holding one directoryName, the issuer's subject (§4.2.3).
        E.encodeImplicit(0, E.encodeSequence([E.encodeSequence([directoryName(issuer.subject.der)])])),
        signatureAlgorithm,
        E.encodeInteger(serialNumber),
        E.encodeSequence([E.encodeTime(second(notBefore), 'GeneralizedTime'), E.encodeTime(second(notAfter), 'GeneralizedTime')]),
        // One role (§4.4.5): RoleSyntax with roleName [1], a URI.
        E.encodeSequence([E.encodeAttribute(OID_ROLE, [E.encodeSequence([E.encodeExplicit(1, uri(role))])])]),
        E.encodeExtensions([
            { oid: OID_AUTHORITY_KEY_IDENTIFIER, value: E.encodeAuthorityKeyIdentifier(issuerKeyId) },
            // targetInformation (§4.3.2), critical: SEQUENCE OF Targets, one targetName [0].
            { oid: OID_TARGET_INFORMATION, critical: true, value: E.encodeSequence([E.encodeSequence([E.encodeExplicit(0, dnsName(target))])]) },
        ]),
    ]);
    return E.encodeSequence([acinfo, signatureAlgorithm, E.encodeBitString(await sign(E, signingKey, acinfo))]);
}
