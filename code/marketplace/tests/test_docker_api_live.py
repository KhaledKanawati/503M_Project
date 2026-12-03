"""The Docker acceptance client is also exercised against the existing real HTTPS stack."""
import json
import pytest
from market.secret_store import unprotect
from deploy.docker.verify_stack import verify_api
from test_secure_stack import secure_environment

pytestmark=pytest.mark.live


def test_new_docker_acceptance_client_checks_actual_native_https_contracts(tmp_path):
    with secure_environment(tmp_path) as stack:
        tickets=json.loads(unprotect((tmp_path/'operator-secrets/mfa-tickets.dpapi').read_bytes()))
        result=verify_api(stack['ca'],tickets,port=stack['port'],media_port=stack['media_port'])
        assert len(result)>=40
        assert {200,201,202,401,403,404,409,400}<=set(r['status'] for r in result if 'status' in r)
