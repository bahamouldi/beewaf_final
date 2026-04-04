import sys
sys.path.insert(0, '.')
try:
    from waf.rules import COMPILED_RULES, check_regex_rules
    print(f'Total compiled rules: {len(COMPILED_RULES)}')
    print('OK - all patterns compiled successfully')

    tests = [
        {"name": "SQLi", "path": "/?id=1' OR 1=1--", "body": "", "headers": {}, "expect_block": True},
        {"name": "XSS", "path": "/", "body": "<script>alert(1)</script>", "headers": {}, "expect_block": True},
        {"name": "XXE", "path": "/", "body": "<!ENTITY % xxe SYSTEM \"file:///etc/passwd\">", "headers": {}, "expect_block": True},
        {"name": "Windows CMDI", "path": "/", "body": "cmd /c whoami", "headers": {}, "expect_block": True},
        {"name": "Benign", "path": "/dashboard/settings", "body": "", "headers": {"host": "dev.idts.dpc.com.tn"}, "expect_block": False},
        {"name": "CSS Hex (FP)", "path": "/?color=0xffffff", "body": "", "headers": {}, "expect_block": False},
        {"name": "Touch FP", "path": "/help", "body": "Please touch the screen", "headers": {}, "expect_block": False},
    ]

    for t in tests:
        blocked, reason = check_regex_rules(t["path"], t["body"], t["headers"])
        if blocked == t["expect_block"]:
            print(f'[PASS] {t["name"]} - Blocked: {blocked} (Expected: {t["expect_block"]}) Reason: {reason}')
        else:
            print(f'[FAIL] {t["name"]} - Blocked: {blocked} (Expected: {t["expect_block"]}) Reason: {reason}')
except Exception as e:
    import traceback
    traceback.print_exc()
