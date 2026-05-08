class ThreatScore:

    @staticmethod
    def calculate(processes, network, malware):

        score = 0

        if "malfind" in str(malware).lower():
            score += 50

        if "powershell" in str(processes).lower():
            score += 20

        if "ESTABLISHED" in str(network):
            score += 10

        return min(score, 100)