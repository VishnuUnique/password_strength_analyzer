import math
import getpass
import re

COMMON_PASSWORDS = {
    "password", "password123", "123456", "123456789", "qwerty",
    "admin", "letmein", "welcome", "iloveyou", "india123"
}

def analyze_password(password: str) -> dict:
    """Return a transparent heuristic assessment; never stores the password."""
    if not password:
        return {"score": 0, "rating": "Very Weak", "issues": ["Password is empty."],
                "suggestions": ["Create a password with at least 12 characters."]}

    pool = 0
    checks = {
        "lowercase": bool(re.search(r"[a-z]", password)),
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "digits": bool(re.search(r"\d", password)),
        "symbols": bool(re.search(r"[^A-Za-z0-9]", password)),
    }
    pool = sum(size for present, size in zip(checks.values(), [26, 26, 10,  symbol_count(password)]) if present)
    # Estimate is a rough upper-bound entropy indicator, not a password-cracking simulation.
    entropy = len(password) * math.log2(max(pool, 1))
    score = 0
    score += 1 if len(password) >= 8 else 0
    score += 1 if len(password) >= 12 else 0
    score += 1 if len(password) >= 16 else 0
    score += 1 if sum(checks.values()) >= 3 else 0
    score += 1 if sum(checks.values()) == 4 else 0

    issues, suggestions = [], []
    if len(password) < 12:
        issues.append("Password is shorter than 12 characters.")
        suggestions.append("Use a longer passphrase (12–16+ characters).")
    if not checks["lowercase"] or not checks["uppercase"]:
        issues.append("It does not contain both lowercase and uppercase letters.")
        suggestions.append("Consider mixing letter cases, if that helps memorability.")
    if not checks["digits"]:
        issues.append("It contains no digits.")
        suggestions.append("Add a digit or use a longer passphrase.")
    if not checks["symbols"]:
        issues.append("It contains no symbol.")
        suggestions.append("Consider a symbol, but prioritize length and uniqueness.")
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        issues.append("This matches a commonly used weak password.")
        suggestions.append("Do not use common passwords or predictable variations.")
    if re.search(r"(.)\1{3,}", password):
        score = max(0, score - 1)
        issues.append("It contains a character repeated four or more times.")
    if re.search(r"1234|abcd|qwer|password", password.lower()):
        score = max(0, score - 1)
        issues.append("It contains a predictable sequence or pattern.")

    rating = ["Very Weak", "Weak", "Fair", "Good", "Strong", "Very Strong"][max(0, min(score, 5))]
    if not issues:
        issues.append("No obvious weaknesses found by these basic checks.")
    return {"score": score, "rating": rating, "estimated_entropy_bits": round(entropy, 1),
            "checks": checks, "issues": issues, "suggestions": suggestions}

def symbol_count(_password):
    # Approximate printable symbol alphabet size for the entropy estimate.
    return 32

def main():
    print("=== Password Strength Analyzer ===")
    print("Your password is assessed locally and is not saved.")
    password = getpass.getpass("Enter a password to assess: ")
    result = analyze_password(password)
    print(f"\nRating: {result['rating']} ({result['score']}/5)")
    if "estimated_entropy_bits" in result:
        print(f"Rough entropy estimate: {result['estimated_entropy_bits']} bits")
    print("\nChecks:")
    for name, passed in result.get("checks", {}).items():
        print(f"  {'[PASS]' if passed else '[WARN]'} {name.title()}")
    print("\nFindings:")
    for item in result["issues"]:
        print(f"  - {item}")
    if result["suggestions"]:
        print("\nSuggestions:")
        for item in result["suggestions"]:
            print(f"  - {item}")
    print("\nNote: This is an educational heuristic, not a guarantee against cracking.")

if __name__ == "__main__":
    main()
