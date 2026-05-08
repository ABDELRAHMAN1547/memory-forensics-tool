from app.analyzers.volatility_runner import VolatilityRunner


class ProcessAnalyzer:

    def __init__(self, memory_file):
        self.runner = VolatilityRunner(memory_file)

    def get_processes(self):
        return self.runner.run_plugin('windows.pslist')

    def get_process_tree(self):
        return self.runner.run_plugin('windows.pstree')

    def detect_injection(self):
        return self.runner.run_plugin('windows.malfind')
        def suspicious_processes(self, process_data):

        suspicious = []

        suspicious_names = [
            'mimikatz.exe',
            'meterpreter.exe',
            'nc.exe'
        ]

        for process in process_data:

            process_name = process.get('ImageFileName', '')

            if process_name.lower() in suspicious_names:
                suspicious.append(process)

        return suspicious