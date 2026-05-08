from app.analyzers.yara_scanner import YaraScanner

scanner = YaraScanner(
    "app/yara_rules/malware_rules.yar"
)

results = scanner.scan_file(
    "samples/memory.dmp"
)

print(results)