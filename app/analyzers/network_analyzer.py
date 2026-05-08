from app.analyzers.volatility_runner import VolatilityRunner


class NetworkAnalyzer:

    def __init__(self, memory_file):
        self.runner = VolatilityRunner(memory_file)

    def get_connections(self):
        return self.runner.run_plugin('windows.netscan')