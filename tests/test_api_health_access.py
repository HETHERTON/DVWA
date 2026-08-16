import json
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "vulnerabilities/api/src/HealthAccessPolicy.php"
ROUTER = ROOT / "vulnerabilities/api/public/index.php"
PHP = shutil.which("php")


@pytest.mark.skipif(PHP is None, reason="PHP CLI is not installed")
def test_connectivity_is_limited_to_authenticated_high_level_sessions():
    script = f"""
require {json.dumps(str(POLICY))};
echo json_encode([
    Src\\HealthAccessPolicy::allowsConnectivity(false, 'high'),
    Src\\HealthAccessPolicy::allowsConnectivity(true, 'impossible'),
    Src\\HealthAccessPolicy::allowsConnectivity(true, 'medium'),
    Src\\HealthAccessPolicy::allowsConnectivity(true, 'high'),
]);
"""

    result = subprocess.run(
        [PHP, "-r", script],
        check=True,
        capture_output=True,
        text=True,
    )

    assert json.loads(result.stdout) == [False, False, False, True]


def test_router_uses_dvwa_session_and_security_level_for_connectivity():
    source = ROUTER.read_text()

    assert "dvwa/includes/dvwaPage.inc.php" in source
    assert (
        "HealthAccessPolicy::allowsConnectivity("
        "dvwaIsLoggedIn(), dvwaSecurityLevelGet())"
    ) in source
