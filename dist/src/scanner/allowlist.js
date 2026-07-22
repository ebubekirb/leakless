/**
 * False-positive suppression: recognize obviously-fake values so example
 * code, docs and templates don't get blocked.
 */
const PLACEHOLDER_WORDS = [
    "example",
    "sample",
    "dummy",
    "placeholder",
    "changeme",
    "change-me",
    "your_",
    "your-",
    "yourkey",
    "insert",
    "redacted",
    "fake",
    "deadbeef",
    "not-a-real",
    "not_a_real",
];
/** True when the value is clearly a placeholder, not a live credential. */
export function isPlaceholder(value) {
    const lower = value.toLowerCase();
    if (PLACEHOLDER_WORDS.some((w) => lower.includes(w)))
        return true;
    // Template syntax: <YOUR_KEY>, ${VAR}, {{var}}, %s …
    if (/[<>{}$%]/.test(value))
        return true;
    // Too little character variety to be a generated credential: "xxxx", "0000…"
    if (new Set(value).size <= 4)
        return true;
    return false;
}
/**
 * User-configured allowlist. Entries are matched as substrings and,
 * when they compile, as regexes — so both raw values and patterns work.
 */
export function isAllowlisted(value, allowlist) {
    return allowlist.some((entry) => {
        if (value.includes(entry))
            return true;
        try {
            return new RegExp(entry).test(value);
        }
        catch {
            return false;
        }
    });
}
