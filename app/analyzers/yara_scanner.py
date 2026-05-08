import yara


class YaraScanner:

    def __init__(self, rule_path):
        self.rules = yara.compile(filepath=rule_path)

    def scan_file(self, memory_file):

        matches = self.rules.match(memory_file)

        results = []

        for match in matches:

            results.append({
                "rule": match.rule,
                "tags": match.tags
            })

        return results