# Contributing to SkillGuard

Contributions that improve detection accuracy, lower false positives, or harden offline safety are welcome.

## Development Setup

```bash
git clone https://github.com/ayushagarwal-code/SkillGuard.git
cd SkillGuard
python -m pip install -e .
```

## Guidelines

1. **Zero External Runtime Calls:** Keep SkillGuard 100% offline with only `flask>=3.0` as a runtime dependency.
2. **Safe Static Analysis Only:** Never execute, import, or dynamically evaluate scanned files.
3. **Rule Additions:** Every new rule should include:
   - A unique stable `rule_id`
   - Clear `severity`, `category`, and `permission`
   - Plain-English `why_it_matters`, `what_to_check`, and `safer_alternative` card text
   - Both a positive detection test and a benign false-positive test
4. **Web UI Security:** Maintain strict CSP compatibility — zero inline scripts, zero inline `style=` attributes, zero `.style.` mutations, and zero `innerHTML`.
5. **Testing:** Run the full suite before opening a pull request:

```bash
python -m compileall -q skillguard skillguard_launcher.py tests
python -B -W error::ResourceWarning -m unittest discover -s tests -v
```
