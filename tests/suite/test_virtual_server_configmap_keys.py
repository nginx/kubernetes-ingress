import socket
import ssl
import time

import pytest
from settings import DEPLOYMENTS, TEST_DATA
from suite.utils.custom_assertions import assert_event_and_get_count, wait_for_event_count_increases
from suite.utils.resources_utils import (
    IC_SELECTOR,
    create_secret_from_yaml,
    delete_secret,
    get_events,
    get_events_for_object,
    get_file_contents,
    get_first_pod_name,
    get_nginx_template_conf,
    get_pods_amount,
    get_vs_nginx_template_conf,
    is_secret_present,
    replace_configmap_from_yaml,
    wait_before_test,
    wait_for_event,
)
from suite.utils.yaml_utils import get_configmap_fields_from_yaml, get_name_from_yaml


def assert_update_events_emitted(virtual_server_setup, new_list, previous_list, expected_amount):
    item_name = f"{virtual_server_setup.namespace}/{virtual_server_setup.vs_name}"
    text_valid = f"Configuration for {item_name} was added or updated"
    text_invalid = "but was not applied"
    new_event = new_list[len(new_list) - 1]
    assert len(new_list) - len(previous_list) == expected_amount
    assert text_valid in new_event.message and text_invalid not in new_event.message


def assert_not_applied_events_emitted(virtual_server_setup, new_list, previous_list, expected_amount):
    item_name = f"{virtual_server_setup.namespace}/{virtual_server_setup.vs_name}"
    text_invalid = f"Configuration for {item_name} was added or updated but was not applied"
    new_event = new_list[len(new_list) - 1]
    assert len(new_list) - len(previous_list) == expected_amount
    assert text_invalid in new_event.message


def assert_update_event_count_increased(virtual_server_setup, new_list, previous_list):
    item_name = f"{virtual_server_setup.namespace}/{virtual_server_setup.vs_name}"
    text_valid = f"Configuration for {item_name} was added or updated"
    text_invalid = "but was not applied"
    for i in range(len(previous_list) - 1, 0, -1):
        if text_valid in previous_list[i].message and text_invalid not in previous_list[i].message:
            assert new_list[i].count - previous_list[i].count >= 1, "We expect the counter to increase"


def assert_keys_without_validation(config, expected_values):
    assert f"proxy_connect_timeout {expected_values['proxy-connect-timeout']};" in config
    assert f"proxy_read_timeout {expected_values['proxy-read-timeout']};" in config
    assert f"client_max_body_size {expected_values['client-max-body-size']};" in config
    assert f"proxy_buffers {expected_values['proxy-buffers']};" in config
    assert f"proxy_buffer_size {expected_values['proxy-buffer-size']};" in config
    assert f"proxy_max_temp_file_size {expected_values['proxy-max-temp-file-size']};" in config
    assert f"set_real_ip_from {expected_values['set-real-ip-from']};" in config
    assert f"real_ip_header {expected_values['real-ip-header']};" in config
    assert f"{expected_values['location-snippets']}" in config
    assert f"{expected_values['server-snippets']}" in config
    assert f"fail_timeout={expected_values['fail-timeout']}" in config
    assert f"proxy_send_timeout {expected_values['proxy-send-timeout']};" in config
    assert f" {expected_values['upstream-zone-size']};" in config


def assert_invalid_values_only_in_snippets(config, invalid_value):
    # NIC now validates every key in this ConfigMap except the snippets, so an
    # invalid value is dropped and the key keeps its default. Only the snippets,
    # which are raw NGINX configuration by design, still carry the value through.
    lines = [line.strip() for line in config.splitlines() if invalid_value in line]
    assert lines, "the snippets should still be rendered"
    assert all(line == invalid_value for line in lines), f"invalid value rendered outside a snippet: {lines}"
    assert "proxy_connect_timeout 60s;" in config
    assert "proxy_read_timeout 60s;" in config
    assert "proxy_send_timeout 60s;" in config
    assert "client_max_body_size 1m;" in config
    assert "fail_timeout=10s" in config


def assert_keys_with_validation(config, expected_values):
    # based on f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys.yaml"
    assert "proxy_buffering off;" in config
    assert "real_ip_recursive on;" in config
    assert f"max_fails={expected_values['max-fails']}" in config
    assert f"keepalive {expected_values['keepalive']};" in config
    assert "listen 80 proxy_protocol;" in config


def assert_keys_with_validation_in_main_config(config, expected_values):
    # based on f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys.yaml"
    assert f"variables_hash_bucket_size {expected_values['variables-hash-bucket-size']};" in config
    assert f"variables_hash_max_size {expected_values['variables-hash-max-size']};" in config


def assert_specific_keys_for_nginx_plus(config, expected_values):
    # based on f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys.yaml"
    assert f"server_tokens \"{expected_values['server-tokens']}\";" in config
    assert "random two least_conn;" not in config and expected_values["lb-method"] in config
    assert "zone " in config and " 512k;" in config


def assert_specific_keys_for_nginx_oss(config, expected_values):
    # based on f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys-oss.yaml"
    assert 'server_tokens "off"' in config
    assert "random two least_conn;" not in config and expected_values["lb-method"] in config
    assert "zone " not in config and " 256k;" not in config


def assert_defaults_of_keys_with_validation_for_nginx_plus(config, unexpected_values):
    assert_common_defaults_of_keys_with_validation(config, unexpected_values)
    assert "zone " in config and " 512k;" in config


def assert_defaults_of_keys_with_validation_for_nginx_oss(config, unexpected_values):
    assert_common_defaults_of_keys_with_validation(config, unexpected_values)
    assert "zone " in config and " 256k;" in config


def assert_common_defaults_of_keys_with_validation(config, unexpected_values):
    assert "proxy_buffering on;" in config
    assert "real_ip_recursive" not in config
    assert "max_fails=1" in config
    assert "keepalive" not in config
    assert "listen 80;" in config
    assert 'server_tokens "on"' in config
    assert "random two least_conn;" in config and unexpected_values["lb-method"] not in config
    assert f"proxy_send_timeout 60s;" in config


def assert_defaults_of_keys_with_validation_in_main_config(config, unexpected_values):
    assert "variables_hash_bucket_size 256;" in config
    assert "variables_hash_max_size 1024;" in config
    assert f"variables_hash_bucket_size {unexpected_values['variables-hash-bucket-size']};" not in config
    assert f"variables_hash_max_size {unexpected_values['variables-hash-max-size']};" not in config


def assert_ssl_keys(config, main_config):
    # based on f"{TEST_DATA}/virtual-server-configmap-keys/configmap-ssl-keys.yaml"
    assert "if ($schema = 'http') {" not in config
    assert "listen 443 ssl proxy_protocol;" in config
    assert "http2 on;" in main_config
    assert "http2 on;" in config


def assert_defaults_of_ssl_keys(config, main_config):
    assert "if ($schema = 'http') {" not in config
    assert "listen 443 ssl;" in config
    assert "http2 on;" not in main_config
    assert "http2 on;" not in config


def negotiate_tls13_cipher(ip_address, host, port, expected_cipher=None, retries=15, interval=1):
    """Connect over TLS 1.3 and return the negotiated cipher name, retrying across NGINX reloads."""
    last_err = None
    last_cipher = None
    ip = ip_address.strip("[]")
    for _ in range(retries):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((ip, port), timeout=5) as conn:
                with ctx.wrap_socket(conn, server_hostname=host) as sock:
                    cipher_name = sock.cipher()[0]
                    last_cipher = cipher_name
                    if expected_cipher is None or cipher_name == expected_cipher:
                        return cipher_name
        except (OSError, ssl.SSLError) as err:
            last_err = err
        time.sleep(interval)
    if last_cipher is not None:
        return last_cipher
    raise AssertionError(f"TLS 1.3 handshake to {ip}:{port} ({host}) failed after {retries} retries: {last_err}")


def wait_for_nginx_conf_containing(v1, ic_namespace, ic_pod_name, expected, retries=30, interval=1):
    """Poll nginx.conf until it contains expected and return the last read, so callers still assert on it."""
    config = get_nginx_template_conf(v1, ic_namespace, ic_pod_name)
    for _ in range(retries):
        if expected in config:
            break
        time.sleep(interval)
        config = get_nginx_template_conf(v1, ic_namespace, ic_pod_name)
    return config


def assert_event(event_list, event_type, reason, message_substring):
    """
    Assert that an event with specific type, reason, and message substring exists.

    :param event_list: List of events
    :param event_type: 'Normal' or 'Warning'
    :param reason: Event reason
    :param message_substring: Substring expected in the event message
    """
    for event in event_list:
        if event.type == event_type and event.reason == reason and message_substring in event.message:
            return
    assert (
        False
    ), f"Expected event with type '{event_type}', reason '{reason}', and message containing '{message_substring}' not found."


@pytest.fixture(scope="function")
def clean_up(request, kube_apis, ingress_controller_prerequisites, test_namespace) -> None:
    """
    Return ConfigMap to the initial state after the test.

    :param request: internal pytest fixture
    :param kube_apis: client apis
    :param ingress_controller_prerequisites:
    :param test_namespace: str
    :return:
    """

    def fin():
        if request.config.getoption("--skip-fixture-teardown") == "no":
            replace_configmap_from_yaml(
                kube_apis.v1,
                ingress_controller_prerequisites.config_map["metadata"]["name"],
                ingress_controller_prerequisites.namespace,
                f"{DEPLOYMENTS}/common/nginx-config.yaml",
            )

    request.addfinalizer(fin)


@pytest.mark.vs
@pytest.mark.vs_config_map
@pytest.mark.parametrize(
    "crd_ingress_controller, virtual_server_setup",
    [
        (
            {"type": "complete", "extra_args": [f"-enable-custom-resources"]},
            {"example": "virtual-server-configmap-keys", "app_type": "simple"},
        )
    ],
    indirect=True,
)
class TestVirtualServerConfigMapNoTls:
    def test_keys(
        self,
        cli_arguments,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        virtual_server_setup,
        clean_up,
    ):
        ic_pods_amount = get_pods_amount(kube_apis.v1, ingress_controller_prerequisites.namespace, IC_SELECTOR)
        ic_pod_name = get_first_pod_name(kube_apis.v1, ingress_controller_prerequisites.namespace, IC_SELECTOR)
        initial_list = get_events(kube_apis.v1, virtual_server_setup.namespace)

        print("Step 1: update ConfigMap with valid keys without validation rules")
        replace_configmap_from_yaml(
            kube_apis.v1,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            f"{TEST_DATA}/virtual-server-configmap-keys/configmap-no-validation-keys.yaml",
        )
        expected_values = get_configmap_fields_from_yaml(
            f"{TEST_DATA}/virtual-server-configmap-keys/configmap-no-validation-keys.yaml"
        )
        wait_before_test(1)
        step_1_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
        step_1_config = get_vs_nginx_template_conf(
            kube_apis.v1,
            virtual_server_setup.namespace,
            virtual_server_setup.vs_name,
            ic_pod_name,
            ingress_controller_prerequisites.namespace,
        )
        assert_update_event_count_increased(virtual_server_setup, step_1_events, initial_list)
        assert_keys_without_validation(step_1_config, expected_values)

        print("Step 2: update ConfigMap with invalid keys without validation rules")
        cm_src = f"{TEST_DATA}/virtual-server-configmap-keys/configmap-no-validation-keys-invalid.yaml"
        replace_configmap_from_yaml(
            kube_apis.v1,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            cm_src,
        )
        # Every rejected key emits its own InvalidValue event before the
        # VirtualServer event, and the client-side event rate limit can delay the
        # VirtualServer event past a fixed sleep, so poll for it instead.
        vs_key = f"{virtual_server_setup.namespace}/{virtual_server_setup.vs_name}"
        assert wait_for_event(
            kube_apis.v1,
            f"Configuration for {vs_key} was added or updated but was not applied",
            virtual_server_setup.namespace,
        ), "VirtualServer did not report the failed reload"
        step_2_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
        step_2_config = get_vs_nginx_template_conf(
            kube_apis.v1,
            virtual_server_setup.namespace,
            virtual_server_setup.vs_name,
            ic_pod_name,
            ingress_controller_prerequisites.namespace,
        )
        assert_not_applied_events_emitted(virtual_server_setup, step_2_events, step_1_events, ic_pods_amount)
        assert_invalid_values_only_in_snippets(step_2_config, "something invalid")

        # to cover the OSS case, this will be changed in the future
        if cli_arguments["ic-type"] == "nginx-ingress":
            data_file = f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys-oss.yaml"
            data_file_invalid = f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys-invalid-oss.yaml"
        else:
            data_file = f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys.yaml"
            data_file_invalid = f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys-invalid.yaml"

        print("Step 3: update ConfigMap with valid keys with validation rules")
        replace_configmap_from_yaml(
            kube_apis.v1,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            data_file,
        )
        expected_values = get_configmap_fields_from_yaml(data_file)
        wait_before_test(1)
        step_3_config = get_vs_nginx_template_conf(
            kube_apis.v1,
            virtual_server_setup.namespace,
            virtual_server_setup.vs_name,
            ic_pod_name,
            ingress_controller_prerequisites.namespace,
        )
        step_3_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
        assert_update_event_count_increased(virtual_server_setup, step_3_events, step_2_events)
        assert_keys_with_validation(step_3_config, expected_values)
        # to cover the OSS case, this will be changed in the future
        if cli_arguments["ic-type"] == "nginx-ingress":
            assert_specific_keys_for_nginx_oss(step_3_config, expected_values)
        else:
            assert_specific_keys_for_nginx_plus(step_3_config, expected_values)

        print("Step 4: update ConfigMap with invalid keys")
        replace_configmap_from_yaml(
            kube_apis.v1,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            data_file_invalid,
        )
        expected_values = get_configmap_fields_from_yaml(data_file_invalid)
        wait_before_test(1)
        step_4_config = get_vs_nginx_template_conf(
            kube_apis.v1,
            virtual_server_setup.namespace,
            virtual_server_setup.vs_name,
            ic_pod_name,
            ingress_controller_prerequisites.namespace,
        )
        step_4_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
        assert_update_event_count_increased(virtual_server_setup, step_4_events, step_3_events)
        if cli_arguments["ic-type"] == "nginx-ingress":
            assert_defaults_of_keys_with_validation_for_nginx_oss(step_4_config, expected_values)
        else:
            assert_defaults_of_keys_with_validation_for_nginx_plus(step_4_config, expected_values)

    def test_keys_in_main_config(
        self,
        cli_arguments,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        virtual_server_setup,
        clean_up,
    ):
        wait_before_test(1)
        ic_pods_amount = get_pods_amount(kube_apis.v1, ingress_controller_prerequisites.namespace, IC_SELECTOR)
        ic_pod_name = get_first_pod_name(kube_apis.v1, ingress_controller_prerequisites.namespace, IC_SELECTOR)
        initial_list = get_events(kube_apis.v1, virtual_server_setup.namespace)
        data_file = f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys.yaml"
        data_file_invalid = f"{TEST_DATA}/virtual-server-configmap-keys/configmap-validation-keys-invalid.yaml"
        config_path = "/etc/nginx/nginx.conf"

        print("Step 5: main config: update ConfigMap with valid keys with validation rules")
        replace_configmap_from_yaml(
            kube_apis.v1,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            data_file,
        )
        expected_values = get_configmap_fields_from_yaml(data_file)
        wait_before_test(1)
        step_5_config = get_file_contents(
            kube_apis.v1, config_path, ic_pod_name, ingress_controller_prerequisites.namespace
        )
        step_5_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
        assert_update_event_count_increased(virtual_server_setup, step_5_events, initial_list)
        assert_keys_with_validation_in_main_config(step_5_config, expected_values)

        print("Step 6: main config: update ConfigMap with invalid keys")
        replace_configmap_from_yaml(
            kube_apis.v1,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            data_file_invalid,
        )
        unexpected_values = get_configmap_fields_from_yaml(data_file_invalid)
        wait_before_test(1)
        step_6_config = get_file_contents(
            kube_apis.v1, config_path, ic_pod_name, ingress_controller_prerequisites.namespace
        )
        step_6_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
        assert_update_event_count_increased(virtual_server_setup, step_6_events, step_5_events)
        assert_defaults_of_keys_with_validation_in_main_config(step_6_config, unexpected_values)

        print("Step 7: main config: special case for hash variables")
        data_file = f"{TEST_DATA}/virtual-server-configmap-keys/configmap-global-variables.yaml"
        expected_values = get_configmap_fields_from_yaml(data_file)
        replace_configmap_from_yaml(
            kube_apis.v1,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            data_file,
        )
        wait_before_test(1)
        step_7_config = get_file_contents(
            kube_apis.v1, config_path, ic_pod_name, ingress_controller_prerequisites.namespace
        )
        step_7_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
        assert_not_applied_events_emitted(virtual_server_setup, step_7_events, step_6_events, ic_pods_amount)
        assert_keys_with_validation_in_main_config(step_7_config, expected_values)


@pytest.mark.vs
@pytest.mark.vs_config_map
@pytest.mark.parametrize(
    "crd_ingress_controller, virtual_server_setup",
    [
        (
            {"type": "complete", "extra_args": [f"-enable-custom-resources"]},
            {"example": "virtual-server-tls", "app_type": "simple"},
        )
    ],
    indirect=True,
)
class TestVirtualServerConfigMapWithTls:
    def test_ssl_keys(
        self,
        cli_arguments,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        virtual_server_setup,
        clean_up,
    ):
        ic_pod_name = get_first_pod_name(kube_apis.v1, ingress_controller_prerequisites.namespace, IC_SELECTOR)
        initial_list = get_events(kube_apis.v1, virtual_server_setup.namespace)

        print("Step 1: update ConfigMap with valid ssl keys")
        replace_configmap_from_yaml(
            kube_apis.v1,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            f"{TEST_DATA}/virtual-server-configmap-keys/configmap-ssl-keys.yaml",
        )
        wait_before_test(1)
        step_1_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
        step_1_config = get_vs_nginx_template_conf(
            kube_apis.v1,
            virtual_server_setup.namespace,
            virtual_server_setup.vs_name,
            ic_pod_name,
            ingress_controller_prerequisites.namespace,
        )
        assert_update_event_count_increased(virtual_server_setup, step_1_events, initial_list)
        assert_ssl_keys(
            step_1_config,
            get_nginx_template_conf(kube_apis.v1, ingress_controller_prerequisites.namespace, ic_pod_name),
        )

        print("Step 2: update ConfigMap with invalid ssl keys")
        replace_configmap_from_yaml(
            kube_apis.v1,
            ingress_controller_prerequisites.config_map["metadata"]["name"],
            ingress_controller_prerequisites.namespace,
            f"{TEST_DATA}/virtual-server-configmap-keys/configmap-ssl-keys-invalid.yaml",
        )
        wait_before_test(1)
        step_2_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
        step_2_config = get_vs_nginx_template_conf(
            kube_apis.v1,
            virtual_server_setup.namespace,
            virtual_server_setup.vs_name,
            ic_pod_name,
            ingress_controller_prerequisites.namespace,
        )
        assert_update_event_count_increased(virtual_server_setup, step_2_events, step_1_events)
        assert_defaults_of_ssl_keys(
            step_2_config,
            get_nginx_template_conf(kube_apis.v1, ingress_controller_prerequisites.namespace, ic_pod_name),
        )

    def test_configmap_events(
        self,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        virtual_server_setup,
        clean_up,
    ):
        ingress_controller_prerequisites.namespace
        configmap_name = ingress_controller_prerequisites.config_map["metadata"]["name"]
        configmap_namespace = ingress_controller_prerequisites.config_map["metadata"]["namespace"]

        # Step 1: Update ConfigMap with valid parameters
        print("Updating ConfigMap with valid parameters")
        replace_configmap_from_yaml(
            kube_apis.v1,
            configmap_name,
            configmap_namespace,
            f"{TEST_DATA}/virtual-server-configmap-keys/configmap-valid.yaml",
        )
        wait_before_test(1)

        # Get events for the ConfigMap
        events = get_events_for_object(
            kube_apis.v1,
            configmap_namespace,
            configmap_name,
        )

        assert len(events) >= 1

        # Assert that the 'updated without error' event is present
        assert_event(
            events,
            "Normal",
            "Updated",
            f"ConfigMap {configmap_namespace}/{configmap_name} updated without error",
        )

        # Step 2: Update ConfigMap with invalid parameters
        print("Updating ConfigMap with invalid parameters")
        replace_configmap_from_yaml(
            kube_apis.v1,
            configmap_name,
            configmap_namespace,
            f"{TEST_DATA}/virtual-server-configmap-keys/configmap-invalid.yaml",
        )
        wait_before_test(1)

        # Get events for the ConfigMap
        events = get_events_for_object(
            kube_apis.v1,
            configmap_namespace,
            configmap_name,
        )

        assert len(events) >= 1

        # Assert that the 'updated with errors' event is present
        assert_event(
            events,
            "Warning",
            "UpdatedWithError",
            f"ConfigMap {configmap_namespace}/{configmap_name} updated with errors. Ignoring invalid values",
        )

    def test_ssl_conf_command_and_ecdh_curve(
        self,
        kube_apis,
        ingress_controller_prerequisites,
        crd_ingress_controller,
        virtual_server_setup,
        clean_up,
    ):
        ic_pod_name = get_first_pod_name(kube_apis.v1, ingress_controller_prerequisites.namespace, IC_SELECTOR)
        configmap_name = ingress_controller_prerequisites.config_map["metadata"]["name"]
        configmap_namespace = ingress_controller_prerequisites.config_map["metadata"]["namespace"]
        secret_path = f"{TEST_DATA}/virtual-server-tls/tls-secret.yaml"
        secret_name = get_name_from_yaml(secret_path)
        updated_ok_text = f"ConfigMap {configmap_namespace}/{configmap_name} updated without error"
        updated_err_text = (
            f"ConfigMap {configmap_namespace}/{configmap_name} updated with errors. Ignoring invalid values"
        )

        create_secret_from_yaml(kube_apis.v1, virtual_server_setup.namespace, secret_path)
        try:
            print("Step 1: update ConfigMap with valid ssl-ecdh-curve, ssl-conf-command, and proxy-ssl-conf-command")
            initial_ok_count = assert_event_and_get_count(
                updated_ok_text, get_events(kube_apis.v1, configmap_namespace)
            )
            replace_configmap_from_yaml(
                kube_apis.v1,
                configmap_name,
                configmap_namespace,
                f"{TEST_DATA}/virtual-server-configmap-keys/configmap-ssl-conf-keys.yaml",
            )
            wait_for_event_count_increases(kube_apis, updated_ok_text, initial_ok_count, configmap_namespace)

            # clean_up from the previous test restores nginx-config without waiting, and that restore emits the
            # same event, so the event count can increase before these keys reach nginx.conf.
            main_config = wait_for_nginx_conf_containing(
                kube_apis.v1,
                ingress_controller_prerequisites.namespace,
                ic_pod_name,
                "ssl_ecdh_curve X25519MLKEM768:P-384;",
            )
            http_block, stream_block = main_config.split("\nstream {", 1)
            assert "ssl_ecdh_curve X25519MLKEM768:P-384;" in http_block
            assert "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;" in http_block
            assert "proxy_ssl_conf_command Groups X25519MLKEM768:P-384;" in http_block
            assert "proxy_ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;" in http_block

            assert "ssl_ecdh_curve X25519MLKEM768:P-384;" in stream_block
            assert "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;" in stream_block
            assert "proxy_ssl_conf_command" not in stream_block

            negotiated = negotiate_tls13_cipher(
                virtual_server_setup.public_endpoint.public_ip,
                virtual_server_setup.vs_host,
                virtual_server_setup.public_endpoint.port_ssl,
                expected_cipher="TLS_AES_256_GCM_SHA384",
            )
            assert negotiated == "TLS_AES_256_GCM_SHA384"

            print("Step 2: update ConfigMap with invalid SSL keys and verify warning events without reload failure")
            vs_updated_text = (
                f"Configuration for {virtual_server_setup.namespace}/{virtual_server_setup.vs_name} "
                "was added or updated"
            )
            step_1_vs_count = next(
                (
                    e.count
                    for e in reversed(get_events(kube_apis.v1, virtual_server_setup.namespace))
                    if e.reason == "AddedOrUpdated" and e.message == vs_updated_text
                ),
                0,
            )
            assert step_1_vs_count >= 1
            before_err_events = get_events(kube_apis.v1, configmap_namespace)
            initial_err_count = next(
                (e.count for e in reversed(before_err_events) if updated_err_text in e.message),
                0,
            )
            replace_configmap_from_yaml(
                kube_apis.v1,
                configmap_name,
                configmap_namespace,
                f"{TEST_DATA}/virtual-server-configmap-keys/configmap-ssl-conf-keys-invalid.yaml",
            )
            if initial_err_count > 0:
                wait_for_event_count_increases(kube_apis, updated_err_text, initial_err_count, configmap_namespace)
            else:
                assert wait_for_event(kube_apis.v1, updated_err_text, configmap_namespace)
            wait_for_event_count_increases(kube_apis, vs_updated_text, step_1_vs_count, virtual_server_setup.namespace)

            expected_warnings = [
                "invalid value for 'ssl-ecdh-curve'",
                "ignoring all ssl-conf-command entries",
                "ignoring all proxy-ssl-conf-command entries",
            ]
            for msg in expected_warnings:
                assert wait_for_event(kube_apis.v1, msg, configmap_namespace)

            events = get_events_for_object(kube_apis.v1, configmap_namespace, configmap_name)
            for msg in expected_warnings:
                assert_event(events, "Warning", "InvalidValue", msg)

            invalid_main_config = get_nginx_template_conf(
                kube_apis.v1, ingress_controller_prerequisites.namespace, ic_pod_name
            )
            assert "ssl_ecdh_curve" not in invalid_main_config
            assert "ssl_conf_command" not in invalid_main_config
            assert "proxy_ssl_conf_command" not in invalid_main_config

            # Verify VirtualServer received a clean AddedOrUpdated event (only emitted when NGINX reload succeeded).
            step_2_vs_events = get_events(kube_apis.v1, virtual_server_setup.namespace)
            step_2_vs_count = next(
                (
                    e.count
                    for e in reversed(step_2_vs_events)
                    if e.reason == "AddedOrUpdated" and e.message == vs_updated_text
                ),
                0,
            )
            assert step_2_vs_count > step_1_vs_count
            assert all("but was not applied" not in e.message for e in step_2_vs_events)
        finally:
            if is_secret_present(kube_apis.v1, secret_name, virtual_server_setup.namespace):
                delete_secret(kube_apis.v1, secret_name, virtual_server_setup.namespace)
