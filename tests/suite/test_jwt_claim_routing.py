"""
Routing on validated JWT claims (#11175). Only behaviour that depends on NGINX at runtime is tested here;
config generation is covered by Go tests. Scenario IDs refer to
docs/developer/jwt-claim-routing-high-level-design.md.
"""

import socket

import pytest
import requests
import yaml
from settings import TEST_DATA
from suite.utils.custom_resources_utils import read_custom_resource
from suite.utils.jwt_authorization_utils import jwk_secret_valid_src, read_token
from suite.utils.policy_resources_utils import create_policy_from_yaml, delete_policy, wait_for_valid_policy
from suite.utils.resources_utils import (
    close_sockets,
    create_secret_from_yaml,
    delete_secret,
    retry_get_until_status_code,
    wait_before_test,
)
from suite.utils.vs_vsr_resources_utils import (
    create_v_s_route_from_yaml,
    create_virtual_server,
    delete_and_create_vs_from_yaml,
    delete_v_s_route,
    delete_virtual_server,
)

DATA = f"{TEST_DATA}/jwt-claim-routing"
std_vs_src = f"{DATA}/standard/virtual-server.yaml"
routing_vs_src = f"{DATA}/spec/virtual-server-routing.yaml"
vsr_vs_src = f"{DATA}/spec/virtual-server-vsr.yaml"
vsr_src = f"{DATA}/spec/virtual-server-route.yaml"
TOKENS = f"{TEST_DATA}/jwt-policy/tokens"


def token(name):
    return read_token(f"{TOKENS}/routing-{name}.jwt")


def load(path):
    with open(path) as f:
        return yaml.safe_load(f)


def hold_request_open(ip, port, host, path, jwt):
    """Like hold_requests_open, with a token, so the request passes auth_jwt and waits for its body upstream."""
    sock = socket.create_connection((ip, port), timeout=10)
    sock.sendall(f"POST {path} HTTP/1.1\r\nHost: {host}\r\ntoken: {jwt}\r\nContent-Length: 1024\r\n\r\n".encode())
    wait_before_test(1)
    return [sock]


@pytest.mark.skip_for_nginx_oss
@pytest.mark.policies
@pytest.mark.policies_jwt
@pytest.mark.parametrize(
    "crd_ingress_controller, virtual_server_setup",
    [
        (
            {"type": "complete", "extra_args": ["-enable-custom-resources", "-enable-leader-election=false"]},
            {"example": "jwt-claim-routing", "app_type": "simple"},
        )
    ],
    indirect=True,
)
class TestJWTClaimRouting:
    @pytest.fixture(autouse=True)
    def resources(self, kube_apis, crd_ingress_controller, virtual_server_setup, test_namespace):
        """The JWK secret and the routing JWT policy, for every test."""
        secret = create_secret_from_yaml(kube_apis.v1, test_namespace, jwk_secret_valid_src)
        pol = create_policy_from_yaml(kube_apis.custom_objects, f"{DATA}/policies/jwt-routing.yaml", test_namespace)
        wait_for_valid_policy(kube_apis, test_namespace, pol)
        self.extra_policies = []
        yield
        delete_and_create_vs_from_yaml(
            kube_apis.custom_objects, virtual_server_setup.vs_name, std_vs_src, virtual_server_setup.namespace
        )
        for name in self.extra_policies:
            delete_policy(kube_apis.custom_objects, name, test_namespace)
        delete_policy(kube_apis.custom_objects, pol, test_namespace)
        delete_secret(kube_apis.v1, secret, test_namespace)

    def add_policy(self, kube_apis, namespace, name):
        pol = create_policy_from_yaml(kube_apis.custom_objects, f"{DATA}/policies/{name}.yaml", namespace)
        wait_for_valid_policy(kube_apis, namespace, pol)
        self.extra_policies.append(pol)
        return pol

    def apply_vs(self, kube_apis, setup, vs, unauthenticated=401):
        """Apply vs and wait until a request without a token gets the code the route returns for a 401."""
        delete_virtual_server(kube_apis.custom_objects, setup.vs_name, setup.namespace)
        create_virtual_server(kube_apis.custom_objects, vs, setup.namespace)
        resp = retry_get_until_status_code(setup.backend_1_url, setup.vs_host, unauthenticated, timeout=5)
        assert resp.status_code == unauthenticated, f"VirtualServer not applied, last status {resp.status_code}"

    def get(self, setup, url, tok=None, **headers):
        if tok:
            headers["token"] = token(tok)
        return requests.get(url, headers={"host": setup.vs_host, **headers}, timeout=5)

    def test_routes_on_validated_claims(self, kube_apis, virtual_server_setup):
        """
        S1-S4, S8, S9: tokens reach the upstream their claims select; a missing claim or a case mismatch falls
        through to the default. A token with matching claims but a bad signature, or no token, gets 401, and a
        token that fails the policy's authorization gets 403, before any route is chosen.
        """
        setup = virtual_server_setup
        self.apply_vs(kube_apis, setup, load(routing_vs_src))
        url = setup.backend_1_url

        staff = self.get(setup, url, "staff")
        assert staff.status_code == 200 and "Server name: backend1-" in staff.text
        premium = self.get(setup, url, "premium")
        assert premium.status_code == 200 and "Server name: backend1-" in premium.text
        for tok in ["premium-lowercase", "regular"]:
            resp = self.get(setup, url, tok)
            assert resp.status_code == 200 and "Server name: backend2-" in resp.text, f"{tok}: {resp.text}"
        assert self.get(setup, url, "other-audience").status_code == 403
        assert self.get(setup, url, "forged-premium").status_code == 401

    def test_query_string_and_token_source(self, kube_apis, virtual_server_setup):
        """
        S19 (V3): the query string reaches a rewritePath target through internal_redirect, and no '?' is added
        without one. S10 (V1): claims come from the policy's token header, not from Authorization.
        """
        setup = virtual_server_setup
        self.apply_vs(kube_apis, setup, load(routing_vs_src))
        url = setup.backend_1_url

        assert "URI: /rewritten?a=1&b=2" in self.get(setup, f"{url}?a=1&b=2", "premium").text
        uri_lines = [line for line in self.get(setup, url, "premium").text.splitlines() if line.startswith("URI:")]
        assert uri_lines == ["URI: /rewritten"]
        resp = self.get(setup, url, "regular", Authorization=f"Bearer {token('premium')}")
        assert "Server name: backend2-" in resp.text

    def test_entry_errors_and_fail_closed(self, kube_apis, virtual_server_setup):
        """
        S15 (V7): the route's error pages apply to errors from the entry location. S16 (R3): a JWT condition
        without a JWT policy returns 500 and the VirtualServer gets a Warning.
        """
        setup = virtual_server_setup
        vs = load(routing_vs_src)
        vs["spec"]["routes"][0]["errorPages"] = [{"codes": [401], "return": {"code": 418, "body": "route error page"}}]
        self.apply_vs(kube_apis, setup, vs, unauthenticated=418)

        resp = self.get(setup, setup.backend_1_url)
        assert resp.status_code == 418 and "route error page" in resp.text
        assert self.get(setup, setup.backend_2_url, "staff").status_code == 500
        vs = read_custom_resource(kube_apis.custom_objects, setup.namespace, "virtualservers", setup.vs_name)
        assert vs["status"]["state"] == "Warning"
        assert "has no JWT policy" in vs["status"]["message"]

    def test_cors_preflight_without_token(self, kube_apis, virtual_server_setup, test_namespace):
        """S14 (V6): a CORS preflight without a token gets 204 from the entry location."""
        setup = virtual_server_setup
        cors = self.add_policy(kube_apis, test_namespace, "cors")
        vs = load(routing_vs_src)
        vs["spec"]["routes"][0]["policies"].append({"name": cors})
        self.apply_vs(kube_apis, setup, vs)

        resp = requests.options(
            setup.backend_1_url,
            headers={"host": setup.vs_host, "Origin": "https://example.com", "Access-Control-Request-Method": "GET"},
            timeout=5,
        )
        assert resp.status_code == 204
        assert resp.headers.get("Access-Control-Allow-Origin") == "https://example.com"

    @pytest.mark.parametrize("with_spec_limit", [False, True])
    def test_rate_limit_counts_validated_requests(
        self, kube_apis, virtual_server_setup, test_namespace, with_spec_limit
    ):
        """
        S20, S21 (V4): with a route rate limit of 1 request per second, requests rejected in the entry location
        do not use the budget; with a spec-level limit too, the route limit still applies.
        """
        setup = virtual_server_setup
        vs = load(routing_vs_src)
        route_limit = self.add_policy(kube_apis, test_namespace, "rate-limit-route")
        vs["spec"]["routes"][0]["policies"].append({"name": route_limit})
        if with_spec_limit:
            vs["spec"]["policies"] = [{"name": self.add_policy(kube_apis, test_namespace, "rate-limit-spec")}]
        self.apply_vs(kube_apis, setup, vs)
        url = setup.backend_1_url

        if with_spec_limit:
            # The readiness probe consumed the entry's 1r/s allowance before JWT authentication.
            wait_before_test(2)
        else:
            for _ in range(3):
                assert self.get(setup, url, "forged-premium").status_code == 401
        assert self.get(setup, url, "staff").status_code == 200
        assert self.get(setup, url, "staff").status_code == 429

    @pytest.mark.parametrize("with_spec_limit", [False, True])
    def test_connection_limit_applies(self, kube_apis, virtual_server_setup, test_namespace, with_spec_limit):
        """S30 (V4): the route connection limit of 1 applies, with or without a spec-level limit."""
        setup = virtual_server_setup
        vs = load(routing_vs_src)
        vs["spec"]["routes"][0]["policies"].append(
            {"name": self.add_policy(kube_apis, test_namespace, "connection-limit-route")}
        )
        if with_spec_limit:
            vs["spec"]["policies"] = [{"name": self.add_policy(kube_apis, test_namespace, "connection-limit-spec")}]
        self.apply_vs(kube_apis, setup, vs)

        endpoint = setup.public_endpoint
        sockets = hold_request_open(endpoint.public_ip, endpoint.port, setup.vs_host, "/backend1", token("staff"))
        try:
            limited = self.get(setup, setup.backend_1_url, "staff").status_code
        finally:
            close_sockets(sockets)
        assert limited == 429
        assert self.get(setup, setup.backend_1_url, "staff").status_code == 200

    def test_virtual_server_route(self, kube_apis, virtual_server_setup, test_namespace):
        """
        S5-S7, S12: a subroute with its own JWT policy matches on a JOSE header and a $jwt_claim_ variable
        together, and returns a response; other tokens fall through; no token gets 401.
        """
        setup = virtual_server_setup
        vsr_name = create_v_s_route_from_yaml(kube_apis.custom_objects, vsr_src, test_namespace)
        try:
            delete_and_create_vs_from_yaml(kube_apis.custom_objects, setup.vs_name, vsr_vs_src, setup.namespace)
            resp = retry_get_until_status_code(setup.backend_1_url, setup.vs_host, 401, timeout=5)
            assert resp.status_code == 401, f"VirtualServerRoute not applied, last status {resp.status_code}"

            alice = self.get(setup, setup.backend_1_url, "staff")
            assert alice.status_code == 200 and "hello alice" in alice.text
            bob = self.get(setup, setup.backend_1_url, "premium")
            assert bob.status_code == 200 and "Server name: backend2-" in bob.text
            assert self.get(setup, setup.backend_1_url, "forged-premium").status_code == 401
        finally:
            delete_and_create_vs_from_yaml(kube_apis.custom_objects, setup.vs_name, std_vs_src, setup.namespace)
            delete_v_s_route(kube_apis.custom_objects, vsr_name, test_namespace)
            wait_before_test()
