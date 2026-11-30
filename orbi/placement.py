"""Checks that a device is on the Wi-Fi it belongs on.

Smart-home gear (speakers, plugs, cameras, TVs) belongs on the IoT Wi-Fi, where it can't reach computers and phones.
A computer or phone on the IoT Wi-Fi is the reverse mistake, or someone moving a device to dodge the rules.
The router's category and brand are the only signals here, so these rules are heuristics: a TV on the main Wi-Fi is
sometimes deliberate, which is why each device is flagged once and nothing is blocked.
"""
from .identity import GENERAL_PURPOSE, _brand

# Makers that sell mostly smart-home or streaming gear (not phones or computers).
IOT_BRANDS = {"amazon", "sonos", "google", "tp-link", "philips", "ring", "roku", "wyze", "ecobee", "nest", "meross",
              "govee", "wemo", "belkin", "lutron", "arlo", "eufy", "shelly", "tuya"}
# Words in the router's category that mean smart-home or streaming gear.
IOT_CATEGORY_WORDS = ("SPEAKER", "TV", "CAMERA", "SMART", "PLUG", "STREAM", "IOT", "THERMOSTAT", "DOORBELL",
                      "LIGHT", "HUB", "SENSOR", "APPLIANCE", "PRINTER")


def is_smart_home(brand: str, category: str) -> bool:
    cat = (category or "").upper()
    return _brand(brand) in IOT_BRANDS or any(w in cat for w in IOT_CATEGORY_WORDS)


def issue(brand: str, category: str, network: str) -> str | None:
    """Why the device is on the wrong Wi-Fi, or None. `network` is what network_of() reports."""
    if network == "main" and is_smart_home(brand, category):
        return "smart-home device on the main Wi-Fi (the IoT Wi-Fi keeps it away from computers and phones)"
    if network == "iot" and (category or "").upper() in GENERAL_PURPOSE:
        return "a computer or phone on the IoT Wi-Fi"
    return None
