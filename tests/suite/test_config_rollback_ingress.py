"""Tests for config rollback with Ingress resources."""

import copy
from ipaddress import ip_address

import pytest
import yaml
from kubernetes.client import DiscoveryV1Api
from settings import TEST_DATA
from suite.utils.custom_assertions import (
    assert_ingress_conf_not_exists,
    assert_valid_ts,
    wait_and_assert_status_code,
)
from suite.utils.resources_utils import (
    IC_SELECTOR,
    create_example_app,
    create_ingress,
    create_ingress_from_yaml,
    create_items_from_yaml,
    create_service,
    delete_common_app,
    delete_ingress,
    delete_items_from_yaml,
    delete_namespace,
    ensure_connection_to_public_endpoint,
    generate_e2e_run_id,
    get_e2e_run_selector,
    get_events_for_object,
    get_first_pod_name,
    get_ingress_nginx_template_conf,
    get_pod_list,
    get_reload_count,
    get_ts_nginx_template_conf,
    replace_configmap,
    replace_ingress,
    retry_get_until_body_contains,
    wait_before_test,
    wait_for_event,
    wait_for_reload,
    wait_until_all_pods_are_ready,
)
from suite.utils.yaml_utils import get_first_ingress_host_from_yaml, get_name_from_yaml


class IngressSetup:
    """Encapsulate ingress_setup details.

    Attributes:
        ingress_name (str): name of the created Ingress resource
        ingress_host (str): first hostname from the Ingress spec
        ingress_pod_name (str): IC pod name at fixture creation time
        namespace (str): test namespace
    """

    def __init__(self, ingress_name, ingress_host, ingress_pod_name, namespace):
        self.ingress_name = ingress_name
        self.ingress_host = ingress_host
        self.ingress_pod_name = ingress_pod_name
        self.namespace = namespace


ingress_src = f"{TEST_DATA}/config-rollback/ingress/ingress.yaml"
ingress_invalid_snippet_src = f"{TEST_DATA}/config-rollback/ingress/ingress-invalid-snippet.yaml"
ingress_2_src = f"{TEST_DATA}/config-rollback/ingress/ingress-2.yaml"


@pytest.mark.ingresses
@pytest.mark.parametrize(
    "crd_ingress_controller, transport_server_setup",
    [
        (
            {
                "type": "complete",
                "extra_args": [
                    "-enable-custom-resources",
                    "-enable-config-safety",
                    "-enable-snippets",
                    "-global-configuration=nginx-ingress/nginx-configuration",
                ],
            },
            {"example": "transport-server-tcp-load-balance"},
        )
    ],
    indirect=True,
)
class TestConfigRollbackIngressCreate:
    """Tests that create their own Ingress resources — no prior config to fall back to."""

    def test_create_invalid_ingress(
        self,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        ingress_controller_endpoint,
        transport_server_setup,
        test_namespace,
    ):
        """Create an Ingress with an invalid snippet — no prior config, conf file removed, no traffic."""
        # Step 1: create Ingress with invalid server-snippet baked in
        ingress_name = create_ingress_from_yaml(
            kube_apis.networking_v1,
            test_namespace,
            ingress_invalid_snippet_src,
        )
        wait_before_test()

        # Step 2: conf file removed — no traffic served
        assert_ingress_conf_not_exists(
            kube_apis,
            get_first_pod_name(kube_apis.v1, ingress_controller_prerequisites.namespace, IC_SELECTOR),
            ingress_controller_prerequisites.namespace,
            test_namespace,
            ingress_name,
        )
        wait_and_assert_status_code(
            404,
            f"http://{ingress_controller_endpoint.public_ip}:{ingress_controller_endpoint.port}/backend1",
            "config-rollback-invalid-ingress.example.com",
        )

        # Step 3: event contains actual nginx error, but no "rolled back" (nothing to roll back to)
        ing_events = get_events_for_object(kube_apis.v1, test_namespace, ingress_name)
        latest = ing_events[-1]
        assert "AddedOrUpdatedWithError" in latest.reason
        assert "but was not applied" in latest.message
        assert 'invalid value "invalid" in "sub_filter_once" directive' in latest.message

        # Cleanup
        delete_ingress(kube_apis.networking_v1, ingress_name, test_namespace)


@pytest.mark.ingresses
@pytest.mark.parametrize(
    "crd_ingress_controller, transport_server_setup",
    [
        (
            {
                "type": "complete",
                "extra_args": [
                    "-enable-custom-resources",
                    "-enable-config-safety",
                    "-enable-snippets",
                    "-global-configuration=nginx-ingress/nginx-configuration",
                ],
            },
            {"example": "transport-server-tcp-load-balance"},
        )
    ],
    indirect=True,
)
class TestConfigRollbackIngress:
    """Tests that require an existing valid Ingress with app."""

    @pytest.fixture(scope="class")
    def ingress_setup(
        self,
        request,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        ingress_controller_endpoint,
        test_namespace,
    ) -> IngressSetup:
        """Create an Ingress with a backend app for the test class."""
        e2e_run_id = generate_e2e_run_id()
        create_items_from_yaml(kube_apis, ingress_src, test_namespace)
        ingress_name = get_name_from_yaml(ingress_src)
        ingress_host = get_first_ingress_host_from_yaml(ingress_src)
        create_example_app(kube_apis, "simple", test_namespace, e2e_run_id=e2e_run_id)
        wait_until_all_pods_are_ready(kube_apis.v1, test_namespace, get_e2e_run_selector(e2e_run_id))
        ensure_connection_to_public_endpoint(
            ingress_controller_endpoint.public_ip,
            ingress_controller_endpoint.port,
            ingress_controller_endpoint.port_ssl,
        )
        ic_pod_name = get_first_pod_name(kube_apis.v1, ingress_controller_prerequisites.namespace, IC_SELECTOR)

        def fin():
            if request.config.getoption("--skip-fixture-teardown") == "no":
                delete_common_app(kube_apis, "simple", test_namespace)
                delete_items_from_yaml(kube_apis, ingress_src, test_namespace)

        request.addfinalizer(fin)
        return IngressSetup(ingress_name, ingress_host, ic_pod_name, test_namespace)

    @pytest.mark.parametrize(
        "annotations,expected_conf_absent,expected_nginx_error",
        [
            (
                {"nginx.org/server-snippets": "sub_filter_once invalid;"},
                "sub_filter_once",
                'invalid value "invalid" in "sub_filter_once" directive',
            ),
            (
                {"nginx.org/location-snippets": "add_header;"},
                "add_header",
                'invalid number of arguments in "add_header" directive',
            ),
            # proxy-buffer-size alone (default proxy_buffers = 4 4k = 16k total):
            # proxy_busy_buffers_size must be < pool minus one buffer = 12k, but 16k > 12k
            (
                {"nginx.org/proxy-buffer-size": "16k"},
                "proxy_buffer_size 16k",
                '"proxy_busy_buffers_size" must be less than the size of all "proxy_buffers" minus one buffer',
            ),
            # both set explicitly but incompatible: pool = 2 * 4k = 8k, buffer_size = 32k > 4k
            (
                {"nginx.org/proxy-buffer-size": "32k", "nginx.org/proxy-buffers": "2 4k"},
                "proxy_buffer_size 32k",
                '"proxy_busy_buffers_size" must be less than the size of all "proxy_buffers" minus one buffer',
            ),
        ],
    )
    def test_ingress_rollback(
        self,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        transport_server_setup,
        ingress_controller_endpoint,
        ingress_setup,
        test_namespace,
        annotations,
        expected_conf_absent,
        expected_nginx_error,
    ):
        """Patch an existing valid Ingress with an invalid annotation — config rolls back."""
        ingress_url = f"http://{ingress_controller_endpoint.public_ip}:{ingress_controller_endpoint.port}/backend1"

        # Step 1: Ingress serves traffic
        wait_and_assert_status_code(200, ingress_url, ingress_setup.ingress_host)

        # Step 2: patch Ingress with invalid annotation(s)
        with open(ingress_src) as f:
            ingress_body = yaml.safe_load(f)
        if "annotations" not in ingress_body["metadata"]:
            ingress_body["metadata"]["annotations"] = {}
        ingress_body["metadata"]["annotations"].update(annotations)
        replace_ingress(kube_apis.networking_v1, ingress_setup.ingress_name, test_namespace, ingress_body)
        wait_before_test()

        # Step 3: traffic still works — invalid config rolled back
        wait_and_assert_status_code(200, ingress_url, ingress_setup.ingress_host)
        # Step 3a: confirm rolled-back nginx conf does NOT contain the invalid directive
        assert expected_conf_absent not in get_ingress_nginx_template_conf(
            kube_apis.v1,
            test_namespace,
            ingress_setup.ingress_name,
            ingress_setup.ingress_pod_name,
            ingress_controller_prerequisites.namespace,
        )

        # Step 4: event contains actual nginx error and rollback confirmation
        ing_events = get_events_for_object(kube_apis.v1, test_namespace, ingress_setup.ingress_name)
        latest = ing_events[-1]
        assert "AddedOrUpdatedWithError" in latest.reason
        assert "but was not applied" in latest.message
        assert "rolled back to previous working config" in latest.message
        assert expected_nginx_error in latest.message

        # Cleanup: restore original Ingress
        with open(ingress_src) as f:
            original_body = yaml.safe_load(f)
        replace_ingress(kube_apis.networking_v1, ingress_setup.ingress_name, test_namespace, original_body)
        wait_before_test()

    @pytest.mark.parametrize(
        "configmap_data,expected_log_error",
        [
            # main context: invalid value for pcre_jit
            ({"main-snippets": "pcre_jit invalid;"}, 'invalid value "invalid" in "pcre_jit" directive'),
            # http context: upstream without a block
            ({"http-snippets": "upstream;"}, 'directive "upstream" has no opening "{"'),
            # http log_format: unknown variable (no $ in error message)
            ({"log-format": "$invalid_nonexistent_var"}, 'unknown "invalid_nonexistent_var" variable'),
            # http variables hash: NIC accepts any unsigned integer, but NGINX
            # cannot build the variables hash with a maximum size of 0. The
            # directive is rendered only in nginx.conf, so this exercises the
            # main config rollback path.
            (
                {"variables-hash-max-size": "0"},
                "could not build variables_hash, you should increase variables_hash_max_size: 0",
            ),
        ],
    )
    def test_configmap_main_snippet_rollback(
        self,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        transport_server_setup,
        ingress_controller_endpoint,
        ingress_setup,
        test_namespace,
        restore_configmap,
        configmap_data,
        expected_log_error,
    ):
        """Invalid ConfigMap setting causes nginx.conf to fail validation and roll back.

        Ingress and TS are unaffected. Parametrized across different ConfigMap keys and nginx
        error types (invalid value, missing block, unknown variable, impossible hash size).
        The variables-hash-max-size case passes NIC-side parsing but is a value that only
        NGINX rejects during configuration testing.
        """
        ingress_url = f"http://{ingress_controller_endpoint.public_ip}:{ingress_controller_endpoint.port}/backend1"

        # Step 1: Ingress serves traffic, capture TS config
        wait_and_assert_status_code(200, ingress_url, ingress_setup.ingress_host)
        ts_conf_before = get_ts_nginx_template_conf(
            kube_apis.v1,
            transport_server_setup.namespace,
            transport_server_setup.name,
            ingress_setup.ingress_pod_name,
            ingress_controller_prerequisites.namespace,
        )

        # Step 2: apply ConfigMap with invalid setting
        config_map = ingress_controller_prerequisites.config_map.copy()
        config_map["data"] = configmap_data
        replace_configmap(
            kube_apis.v1,
            config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            config_map,
        )
        wait_before_test()

        # Step 3: IC logs confirm rollback with actual nginx error
        # BUG: When ConfigMap changes cause nginx.conf to fail validation and roll back,
        # no error event is emitted to the ConfigMap — it still shows reason="Updated" (Normal).
        # An "UpdatedWithError" event should be emitted instead. Because of this bug we also
        # scope the log read to since_seconds=30 to avoid matching a rollback from a previous
        # parametrized test case (we cannot rely on the ConfigMap event to distinguish runs).
        ic_logs = kube_apis.v1.read_namespaced_pod_log(
            ingress_setup.ingress_pod_name, ingress_controller_prerequisites.namespace, since_seconds=30
        )
        assert "Main config validation failed" in ic_logs
        assert expected_log_error in ic_logs
        cm_events = get_events_for_object(
            kube_apis.v1,
            ingress_controller_prerequisites.namespace,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
        )
        latest_cm = cm_events[-1]
        assert latest_cm.reason == "Updated"

        # Step 4: Ingress still responds
        wait_and_assert_status_code(200, ingress_url, ingress_setup.ingress_host)

        # Step 5: TS config unchanged
        ts_conf_after = get_ts_nginx_template_conf(
            kube_apis.v1,
            transport_server_setup.namespace,
            transport_server_setup.name,
            ingress_setup.ingress_pod_name,
            ingress_controller_prerequisites.namespace,
        )
        assert ts_conf_before == ts_conf_after
        assert_valid_ts(kube_apis, transport_server_setup.namespace, transport_server_setup.name)

    def test_configmap_partial_rollback(
        self,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        transport_server_setup,
        ingress_controller_endpoint,
        ingress_setup,
        test_namespace,
        restore_configmap,
    ):
        """ConfigMap location-snippets invalid: consecutive resource failures trigger shared-input
        early exit and skip the remaining resources.
        """
        ingress1_url = f"http://{ingress_controller_endpoint.public_ip}:{ingress_controller_endpoint.port}/backend1"

        # Step 1: create three valid Ingresses
        wait_and_assert_status_code(200, ingress1_url, ingress_setup.ingress_host)
        ingress2_name = create_ingress_from_yaml(kube_apis.networking_v1, test_namespace, ingress_2_src)
        with open(ingress_2_src) as f:
            ingress3 = copy.deepcopy(yaml.safe_load(f))
        ingress3["metadata"]["name"] = "config-rollback-ingress3"
        ingress3["spec"]["rules"][0]["host"] = "config-rollback-ingress3.example.com"
        ingress3_name = create_ingress(kube_apis.networking_v1, test_namespace, ingress3)
        wait_before_test()
        ingress2_host = get_first_ingress_host_from_yaml(ingress_2_src)
        ingress3_host = ingress3["spec"]["rules"][0]["host"]
        ingress2_url = f"http://{ingress_controller_endpoint.public_ip}:{ingress_controller_endpoint.port}/backend1"
        ingress3_url = ingress2_url
        wait_and_assert_status_code(200, ingress2_url, ingress2_host)
        wait_and_assert_status_code(200, ingress3_url, ingress3_host)

        # Step 2: capture TS config before ConfigMap change
        ts_conf_before = get_ts_nginx_template_conf(
            kube_apis.v1,
            transport_server_setup.namespace,
            transport_server_setup.name,
            ingress_setup.ingress_pod_name,
            ingress_controller_prerequisites.namespace,
        )

        # Step 3: apply ConfigMap with invalid location-snippets
        config_map = ingress_controller_prerequisites.config_map.copy()
        config_map["data"] = {"location-snippets": "add_header;"}
        replace_configmap(
            kube_apis.v1,
            config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            config_map,
        )
        wait_before_test()

        # Step 4: logs show threshold-triggered early exit; previous-good traffic keeps working
        ic_logs = kube_apis.v1.read_namespaced_pod_log(
            ingress_setup.ingress_pod_name, ingress_controller_prerequisites.namespace, since_seconds=30
        )
        assert "Shared-input failure detected: 2 consecutive resource configs failed validation" in ic_logs
        assert "Skipping remaining 2 resource(s) and final reload" in ic_logs
        wait_and_assert_status_code(200, ingress1_url, ingress_setup.ingress_host)
        wait_and_assert_status_code(200, ingress2_url, ingress2_host)
        wait_and_assert_status_code(200, ingress3_url, ingress3_host)

        # Step 5: TS config unchanged (stream blocks not affected by location-snippets)
        ts_conf_after = get_ts_nginx_template_conf(
            kube_apis.v1,
            transport_server_setup.namespace,
            transport_server_setup.name,
            ingress_setup.ingress_pod_name,
            ingress_controller_prerequisites.namespace,
        )
        assert ts_conf_before == ts_conf_after
        assert_valid_ts(kube_apis, transport_server_setup.namespace, transport_server_setup.name)

        # Step 6: ConfigMap event reflects partial failure
        cm_events = get_events_for_object(
            kube_apis.v1,
            ingress_controller_prerequisites.namespace,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
        )
        latest_cm = cm_events[-1]
        assert latest_cm.reason == "UpdatedWithError"
        assert "some resource configs failed validation" in latest_cm.message

        # Step 7: restoring the ConfigMap returns the controller to the normal state
        config_map["data"] = {}
        replace_configmap(
            kube_apis.v1,
            config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            config_map,
        )
        wait_before_test()
        wait_and_assert_status_code(200, ingress1_url, ingress_setup.ingress_host)
        wait_and_assert_status_code(200, ingress2_url, ingress2_host)
        wait_and_assert_status_code(200, ingress3_url, ingress3_host)

        # Cleanup
        delete_ingress(kube_apis.networking_v1, ingress2_name, test_namespace)
        delete_ingress(kube_apis.networking_v1, ingress3_name, test_namespace)
        wait_before_test()


@pytest.mark.ingresses
@pytest.mark.parametrize(
    "ingress_controller",
    [{"extra_args": ["-enable-config-safety", "-enable-snippets", "-enable-prometheus-metrics"]}],
    indirect=True,
)
class TestConfigRollbackIngressEndpointSlice:
    def test_endpoint_slice_update_with_rejected_ingress(
        self,
        request,
        kube_apis,
        cli_arguments,
        ingress_controller,
        ingress_controller_prerequisites,
        ingress_controller_endpoint,
        test_namespace,
        e2e_run_id,
    ):
        if request.config.getoption("--skip-fixture-teardown") == "no":
            request.addfinalizer(lambda: delete_namespace(kube_apis.v1, test_namespace))

        create_example_app(kube_apis, "simple", test_namespace, e2e_run_id=e2e_run_id)
        selector = get_e2e_run_selector(e2e_run_id)
        backends = []
        for app in ("backend1", "backend2"):
            backend_selector = f"{selector},app={app}"
            wait_until_all_pods_are_ready(kube_apis.v1, test_namespace, backend_selector)
            backends.append(get_pod_list(kube_apis.v1, test_namespace, backend_selector)[0])
        backend1, backend2 = backends

        # A selectorless Service lets the test swap backends in one EndpointSlice event.
        service_name = "rollback-backend"
        create_service(
            kube_apis.v1,
            test_namespace,
            {"metadata": {"name": service_name}, "spec": {"ports": [{"port": 80, "targetPort": 8080}]}},
        )
        discovery = DiscoveryV1Api(kube_apis.v1.api_client)
        slice_name = discovery.create_namespaced_endpoint_slice(
            test_namespace,
            {
                "metadata": {
                    "name": service_name,
                    "labels": {
                        "kubernetes.io/service-name": service_name,
                        "endpointslice.kubernetes.io/managed-by": "nginx-ingress-e2e",
                    },
                },
                "addressType": f"IPv{ip_address(backend1.status.pod_ip).version}",
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": [backend1.status.pod_ip], "conditions": {"ready": True}}],
            },
        ).metadata.name

        # NIC reconciles Ingresses in hostname order: healthy A, rejected B, healthy C.
        healthy_hosts = ("a-endpoint-rollback.example.com", "c-endpoint-rollback.example.com")
        rejected_name = "b-endpoint-rollback"
        endpoint = ingress_controller_endpoint
        url = f"http://{endpoint.public_ip}:{endpoint.port}/backend1"
        metrics_url = f"http://{endpoint.public_ip}:{endpoint.metrics_port}/metrics"

        def create_test_ingress(host, manifest):
            with open(manifest) as f:
                ingress = yaml.safe_load(f)
            ingress["metadata"]["name"] = host.split(".")[0]
            rule = ingress["spec"]["rules"][0]
            rule["host"] = host
            rule["http"]["paths"][0]["backend"]["service"]["name"] = service_name
            create_ingress(kube_apis.networking_v1, test_namespace, ingress)

        def assert_routes_to(backend):
            backend_identity = f"Server name: {backend.metadata.name}"
            for host in healthy_hosts:
                response = retry_get_until_body_contains(url, host, backend_identity)
                assert (
                    response.status_code == 200 and backend_identity in response.text
                ), f"{host} did not reach {backend.metadata.name}"

        for host in healthy_hosts:
            create_test_ingress(host, ingress_2_src)
        assert_routes_to(backend1)

        # A newly rejected Ingress has no last-known-good file to restore and reload.
        create_test_ingress(f"{rejected_name}.example.com", ingress_invalid_snippet_src)
        assert wait_for_event(
            kube_apis.v1, f"configuration validation failed for {test_namespace}-{rejected_name}", test_namespace
        ), "NGINX did not reject the invalid Ingress"

        ic_namespace = ingress_controller_prerequisites.namespace
        ic_pod = get_first_pod_name(kube_apis.v1, ic_namespace, IC_SELECTOR)
        rejection = f"error adding or updating ingress {test_namespace}/{rejected_name}:"

        def rejected_endpoint_updates():
            logs = kube_apis.v1.read_namespaced_pod_log(ic_pod, ic_namespace, container=cli_arguments["ic-type"])
            return sum("Error updating EndpointSlices" in line and rejection in line for line in logs.splitlines())

        rejections_before = rejected_endpoint_updates()
        reloads_before = get_reload_count(metrics_url)
        discovery.patch_namespaced_endpoint_slice(
            slice_name,
            test_namespace,
            [{"op": "replace", "path": "/endpoints/0/addresses/0", "value": backend2.status.pod_ip}],
            _content_type="application/json-patch+json",
        )

        assert_routes_to(backend2)

        # The controller logs the rejection after UpdateEndpoints returns, including
        # any synchronous reload. Wait for this event before asserting zero on Plus.
        for _ in range(30):
            if rejected_endpoint_updates() > rejections_before:
                break
            wait_before_test(1)
        else:
            pytest.fail("The EndpointSlice update did not report the rejected Ingress")

        expected_reloads = 1 if cli_arguments["ic-type"] == "nginx-ingress" else 0
        if expected_reloads:
            wait_for_reload(metrics_url, reloads_before)
        reload_delta = get_reload_count(metrics_url) - reloads_before
        assert reload_delta == expected_reloads, f"Expected {expected_reloads} reloads, got {reload_delta}"
