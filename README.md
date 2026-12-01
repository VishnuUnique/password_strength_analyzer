# Password Strength Analyzer

## Objective
Evaluate a user-entered password using length, character variety, common-password checks, and simple pattern detection.

## Features
- Hidden password entry using `getpass`
- Length and character-class checks
- Checks against a small built-in weak-password list
- Detects repeated characters and predictable sequences
- Gives a score, findings, and improvement suggestions
- No database, network request, or password storage

## Run
```bash
python password_analyzer.py
```

## Design notes / limitations
The entropy number is only a rough estimate based on an assumed character pool. The score is an educational heuristic. It does not use breached-password databases, password hashing, or a real password-cracking estimator. For real systems, use a vetted password policy and breached-password screening without transmitting plaintext passwords.
