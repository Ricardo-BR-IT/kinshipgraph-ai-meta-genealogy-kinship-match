from __future__ import annotations

import pytest
from decimal import Decimal
from handler import (
    execute_action,
    handle_webhook,
    calculate_crc16_ccitt,
    generate_pix_brcode,
    verify_meta_signature
)


def test_calculate_kinship_probability_primary_action() -> None:
    payload = {
        "user_facebook_id": "fb_graph_992817462",
        "target_profile_id": "ig_target_554839201",
        "include_genetic_trait_simulation": True,
        "cronocoins_topup_amount": 50,
        "asaas_billing_type": "PIX",
        "enable_vip_gold_badge": True
    }
    tenant_ctx = {
        "tenant_id": "tenant_abc",
        "access_token": "fake_token_xyz"
    }

    result = execute_action("calculate_kinship_probability", payload, tenant_ctx)

    assert result["status"] == "success"
    assert result["action"] == "calculate_kinship_probability"
    assert result["user_facebook_id"] == "fb_graph_992817462"
    assert result["target_profile_id"] == "ig_target_554839201"
    assert isinstance(result["kinship_probability_percentage"], float)
    assert isinstance(result["friend_similarity_score"], float)
    assert isinstance(result["genetic_trait_simulation"], list)
    assert len(result["genetic_trait_simulation"]) >= 2
    assert result["meta_graph_api_status"] == "authenticated_graph_synced"
    assert "timestamp" in result


def test_secondary_actions_b2b_edge_cases() -> None:
    # Test generate_affinity_badge with VIP disabled
    badge_payload = {
        "user_facebook_id": "fb_user_123",
        "enable_vip_gold_badge": False
    }
    badge_result = execute_action("generate_affinity_badge", badge_payload, {})
    assert badge_result["status"] == "success"
    assert badge_result["badge_tier"] == "Standard Silver"
    assert badge_result["vip_gold_features_unlocked"] is False
    assert badge_result["cronocoins_reward_granted"] == 5
    assert "viral_share_links" in badge_result

    # Test process_cronocoins_checkout with custom tenant context & custom amount
    checkout_payload = {
        "cronocoins_topup_amount": 100,
        "asaas_billing_type": "PIX"
    }
    tenant_ctx = {
        "pix_key": "custom@domain.com",
        "merchant_name": "Test Merchant Ltda",
        "merchant_city": "RIO DE JANEIRO"
    }
    checkout_result = execute_action("process_cronocoins_checkout", checkout_payload, tenant_ctx)
    assert checkout_result["status"] == "success"
    assert checkout_result["cronocoins_credited"] == 100
    breakdown = checkout_result["financial_breakdown"]
    assert breakdown["gross_amount_brl"] == 150.0
    assert isinstance(breakdown["asaas_gateway_fee_brl"], float)
    assert isinstance(breakdown["net_revenue_brl"], float)
    assert "asaas_pix_payload" in checkout_result
    assert "txid" in checkout_result["asaas_pix_payload"]
    assert "pix_copia_e_cola" in checkout_result["asaas_pix_payload"]


def test_handle_webhook_meta_and_asaas_events() -> None:
    tenant_ctx = {"tenant_id": "tenant_xyz"}

    # Meta comment/messaging event
    meta_event = "instagram_comment_created"
    meta_result = handle_webhook(meta_event, {"comment": "interested"}, tenant_ctx)
    assert meta_result["handled"] is True
    assert meta_result["event_type"] == meta_event
    assert meta_result["tenant_id"] == "tenant_xyz"
    assert meta_result["action_taken"] == "instagram_dm_checkout_link_sent"
    assert meta_result["conversion_funnel"] == "comment_to_pix_initiated"
    assert "timestamp" in meta_result

    # Asaas successful payment event
    payment_event = "payment_confirmed"
    payment_result = handle_webhook(payment_event, {"id": "pay_123"}, tenant_ctx)
    assert payment_result["handled"] is True
    assert payment_result["action_taken"] == "cronocoins_topup_credited_and_vip_unlocked"
    assert payment_result["cronocoins_status"] == "active_credited"

    # Asaas delinquent / failed payment event
    delinquent_event = "payment_overdue_failed"
    delinquent_result = handle_webhook(delinquent_event, {"id": "pay_456"}, tenant_ctx)
    assert delinquent_result["handled"] is True
    assert delinquent_result["action_taken"] == "payment_delinquency_notice_dispatched"
    assert delinquent_result["cronocoins_status"] == "locked_pending_payment"

    # Unknown generic event
    generic_event = "ping_event"
    generic_result = handle_webhook(generic_event, {}, tenant_ctx)
    assert generic_result["handled"] is True
    assert generic_result["action_taken"] == "meta_social_graph_event_logged"
    assert generic_result["status"] == "acknowledged"


def test_boundary_zero_invalid_value_resilience() -> None:
    # Invalid payloads (not dictionaries) raise ValueError
    with pytest.raises(ValueError, match="Payload must be a dictionary."):
        execute_action("calculate_kinship_probability", "not_a_dict", {})  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="Tenant context must be a dictionary."):
        execute_action("calculate_kinship_probability", {}, "not_a_dict")  # type: ignore[arg-type]

    # Unknown action falls back gracefully to calculate_kinship_probability
    fallback_result = execute_action("unknown_action_string", {}, {})
    assert fallback_result["status"] == "success"
    assert fallback_result["action"] == "calculate_kinship_probability"

    # Zero / boundary topup values in process_cronocoins_checkout
    zero_payload = {"cronocoins_topup_amount": 0}
    zero_result = execute_action("process_cronocoins_checkout", zero_payload, {})
    assert zero_result["status"] == "success"
    assert zero_result["cronocoins_credited"] == 0
    assert zero_result["financial_breakdown"]["gross_amount_brl"] == 0.0

    # Test CRC16-CCITT and Pix BRCode utility directly
    brcode = generate_pix_brcode("key@pix.br", "Store Name", "CITY", Decimal("10.00"), "TXID123")
    assert isinstance(brcode, str)
    assert len(brcode) > 10

    # Test Meta Signature verification helper
    secret = "app_secret_123"
    raw_body = b'{"test": "payload"}'
    import hashlib
    import hmac
    valid_sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    
    assert verify_meta_signature(raw_body, valid_sig, secret) is True
    assert verify_meta_signature(raw_body, "sha256=invalidhash", secret) is False
    assert verify_meta_signature(raw_body, "invalidprefix=123", secret) is False
    assert verify_meta_signature(raw_body, "", secret) is False