from app.analyzers.volatility_runner import VolatilityRunner

runner = VolatilityRunner(
    "samples/memory.dmp"
)

result = runner.run_plugin(
    "windows.pslist.PsList"
)

print(result)