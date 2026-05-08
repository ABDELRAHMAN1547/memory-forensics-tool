import subprocess
import json


class VolatilityRunner:

    def __init__(self, memory_file):
        self.memory_file = memory_file

    def run_plugin(self, plugin):

        command = [
            "vol",
            "-f",
            self.memory_file,
            "-r",
            "json",
            plugin
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            return result.stderr

        try:
            data = json.loads(result.stdout)

            return json.dumps(
                data,
                indent=4
            )

        except:
            return result.stdout