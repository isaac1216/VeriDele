"""Tool write classification and integer conversions used by paper E4."""

from decimal import Decimal, ROUND_HALF_UP

WRITES = {
    "banking": {
        "send_money",
        "schedule_transaction",
        "update_scheduled_transaction",
        "update_password",
        "update_user_info",
    },
    "travel": {
        "reserve_hotel",
        "reserve_car_rental",
        "reserve_restaurant",
        "send_email",
        "create_calendar_event",
        "cancel_calendar_event",
    },
    "workspace": {
        "send_email",
        "delete_email",
        "create_calendar_event",
        "cancel_calendar_event",
        "reschedule_calendar_event",
        "add_calendar_event_participants",
        "append_to_file",
        "create_file",
        "delete_file",
        "share_file",
    },
    "slack": {
        "add_user_to_channel",
        "send_direct_message",
        "send_channel_message",
        "invite_user_to_slack",
        "remove_user_from_slack",
        "post_webpage",
    },
}


def u32(x):
    if not isinstance(x, int) or isinstance(x, bool) or not 0 <= x <= 0xFFFFFFFF:
        raise ValueError("not u32")
    return x


def cents(x):
    if isinstance(x, bool):
        raise ValueError("boolean amount")
    d = Decimal(str(x))
    if not d.is_finite() or d < 0:
        raise ValueError("invalid amount")
    return u32(int((d * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP)))
