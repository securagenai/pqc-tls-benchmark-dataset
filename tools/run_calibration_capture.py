"""Execute the authenticated shipped implementation."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.snapshot_entrypoint import execute_snapshot
execute_snapshot('frozen/2bc735aae957e2872954c16adbc17192972d2578/tools/run_calibration_capture.py',globals())
