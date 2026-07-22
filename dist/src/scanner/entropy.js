/**
 * Shannon entropy in bits per character.
 *
 * Real credentials are generated from high-entropy sources and typically
 * score above ~4.0 bits/char; natural language and hand-typed identifiers
 * usually stay below ~3.5. Used as a gate on generic (non-structural)
 * pattern matches to keep false positives down.
 */
export function shannonEntropy(value) {
    if (value.length === 0)
        return 0;
    const freq = new Map();
    for (const ch of value) {
        freq.set(ch, (freq.get(ch) ?? 0) + 1);
    }
    let entropy = 0;
    for (const count of freq.values()) {
        const p = count / value.length;
        entropy -= p * Math.log2(p);
    }
    return entropy;
}
