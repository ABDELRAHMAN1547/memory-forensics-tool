class ThreatScorer:

    def calculate(self, yara_matches, suspicious_connections):

        score = 0

        score += len(yara_matches) * 40
        score += len(suspicious_connections) * 20

        if score > 100:
            score = 100

        return score