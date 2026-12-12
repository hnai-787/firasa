# Acceptable use

FiRasa is a defensive tool. It helps you notice access points that imitate a network you use or manage.

## What FiRasa does

- Asks your operating system for the same Wi-Fi scan its network menu runs.
- Records what nearby access points advertise and compares access points that share or imitate a name.
- Analyses capture files you are authorised to hold.

## What FiRasa does not do, and must not be changed to do

- Transmit frames, deauthenticate, jam, or interfere with any network.
- Put an adapter in monitor mode or capture traffic.
- Join networks, crack or collect passwords, or record client devices.

## Your responsibilities

- Analyse capture files only when you are authorised to collect and hold them.
- Use the scan results for protecting yourself or networks you are responsible for. Do not use them to profile or track other people or their networks.
- Do not treat a flag as proof of an attack, or a lack of flags as proof of safety. Confirm with the network's owner before acting on a result.
- Test evil-twin detection only with copies of networks you own or are authorised to test, in a controlled setting, for a short time. See [docs/LAB_TEST_PROTOCOL.md](docs/LAB_TEST_PROTOCOL.md).

Laws on radio use and on recording network identifiers differ between countries. You are responsible for following the ones that apply to you.

## Disclaimer

FiRasa is a university semester project provided under the MIT licence, without warranty of any kind. It reports signs, not verdicts. It is not a certified security product and must not be the only control protecting a network.
