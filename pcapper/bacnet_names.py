"""What BACnet's numbers mean: services, object types, properties, reasons for
a refusal and the makers of devices. Names follow Wireshark's dissector
(``tshark -G values``, ``bacapp.*`` and ``bvlc.*``); those of the makers stand
in ``bacnet_vendors.json``."""

from __future__ import annotations

import json
from contextlib import suppress
from functools import lru_cache
from pathlib import Path


def _named(text: str) -> dict[int, str]:
    """The names in the order of their numbers; "-" for one that is not used."""
    return {number: name for number, name in enumerate(text.split()) if name != "-"}


LINK_FUNCTIONS = _named("""
    BVLC-Result Write-Broadcast-Distribution-Table Read-Broadcast-Distribution-Table Read-Broadcast-Distribution-Table-Ack Forwarded-NPDU
    Register-Foreign-Device Read-Foreign-Device-Table Read-Foreign-Device-Table-Ack Delete-Foreign-Device-Table-Entry
    Distribute-Broadcast-To-Network Original-Unicast-NPDU Original-Broadcast-NPDU Secured-BVLL""")
NETWORK_MESSAGES = _named("""
    Who-Is-Router-To-Network I-Am-Router-To-Network I-Could-Be-Router-To-Network Reject-Message-To-Network Router-Busy-To-Network
    Router-Available-To-Network Initialize-Routing-Table Initialize-Routing-Table-Ack Establish-Connection-To-Network
    Disconnect-Connection-To-Network Challenge-Request Security-Payload Security-Response Request-Key-Update Update-Key-Set
    Update-Distribution-Key Request-Master-Key Set-Master-Key What-Is-Network-Number Network-Number-Is""")
CONFIRMED = _named("""
    AcknowledgeAlarm ConfirmedCOVNotification ConfirmedEventNotification GetAlarmSummary GetEnrollmentSummary SubscribeCOV AtomicReadFile
    AtomicWriteFile AddListElement RemoveListElement CreateObject DeleteObject ReadProperty ReadPropertyConditional ReadPropertyMultiple
    WriteProperty WritePropertyMultiple DeviceCommunicationControl ConfirmedPrivateTransfer ConfirmedTextMessage ReinitializeDevice VT-Open
    VT-Close VT-Data Authenticate RequestKey ReadRange LifeSafetyOperation SubscribeCOVProperty GetEventInformation
    SubscribeCOVPropertyMultiple ConfirmedCOVNotificationMultiple ConfirmedAuditNotification AuditLogQuery AuthRequest""")
UNCONFIRMED = _named("""
    I-Am I-Have UnconfirmedCOVNotification UnconfirmedEventNotification UnconfirmedPrivateTransfer UnconfirmedTextMessage TimeSynchronization
    Who-Has Who-Is UTC-TimeSynchronization WriteGroup UnconfirmedCOVNotificationMultiple UnconfirmedAuditNotification Who-Am-I You-Are""")
OBJECT_TYPES = _named("""
    analog-input analog-output analog-value binary-input binary-output binary-value calendar command device event-enrollment file group loop
    multi-state-input multi-state-output notification-class program schedule averaging multi-state-value trend-log life-safety-point
    life-safety-zone accumulator pulse-converter event-log global-group trend-log-multiple load-control structured-view access-door timer
    access-credential access-point access-rights access-user access-zone credential-data-input network-security bitstring-value
    characterstring-value date-pattern-value date-value datetime-pattern-value datetime-value integer-value large-analog-value
    octetstring-value positive-integer-value time-pattern-value time-value notification-forwarder alert-enrollment channel lighting-output
    binary-lighting-output network-port elevator-group escalator lift staging audit-log audit-reporter color color-temperature""")

PROPERTIES = _named("""
    acked-transition ack-required action action-text active-text active-vt-session alarm-value alarm-values all all-writes-successful
    apdu-segment-timeout apdu-timeout application-software-version archive bias change-of-state-count change-of-state-time notification-class
    - controlled-variable-reference controlled-variable-units controlled-variable-value cov-increment datelist daylights-savings-status
    deadband derivative-constant derivative-constant-units description description-of-halt device-address-binding device-type effective-period
    elapsed-active-time error-limit event-enable event-state event-type exception-schedule fault-values feedback-value file-access-method
    file-size file-type firmware-revision high-limit inactive-text in-process instance-of integral-constant integral-constant-units
    issue-confirmed-notifications limit-enable list-of-group-members list-of-object-property-references list-of-session-keys local-date
    local-time location low-limit manipulated-variable-reference maximum-output max-apdu-length-accepted max-info-frames max-master
    max-pres-value minimum-off-time minimum-on-time minimum-output min-pres-value model-name modification-date notify-type
    number-of-APDU-retries number-of-states object-identifier object-list object-name object-property-reference object-type optional
    out-of-service output-units event-parameters polarity present-value priority priority-array priority-for-writing process-identifier
    program-change program-location program-state proportional-constant proportional-constant-units protocol-conformance-class
    protocol-object-types-supported protocol-services-supported protocol-version read-only reason-for-halt recipient recipient-list
    reliability relinquish-default required resolution segmentation-supported setpoint setpoint-reference state-text status-flags
    system-status time-delay time-of-active-time-reset time-of-state-count-reset time-synchronization-recipients units update-interval
    utc-offset vendor-identifier vendor-name vt-class-supported weekly-schedule attempted-samples average-value buffer-size
    client-cov-increment cov-resubscription-interval current-notify-time event-time-stamp log-buffer log-device-object-property enable
    log-interval maximum-value minimum-value notification-threshold previous-notify-time protocol-revision records-since-notification
    record-count start-time stop-time stop-when-full total-record-count valid-samples window-interval window-samples maximum-value-time-stamp
    minimum-value-time-stamp variance-value active-cov-subscriptions backup-failure-timeout configuration-files database-revision
    direct-reading last-restore-time maintenance-required member-of mode operation-expected setting silenced tracking-value zone-members
    life-safety-alarm-values max-segments-accepted profile-name auto-slave-discovery manual-slave-address-binding slave-address-binding
    slave-proxy-enable last-notify-record schedule-default accepted-modes adjust-value count count-before-change count-change-time cov-period
    input-reference limit-monitoring-interval logging-object logging-record prescale pulse-rate scale scale-factor update-time
    value-before-change value-set value-change-time align-intervals group-member-names interval-offset last-restart-reason logging-type
    member-status-flags notification-period previous-notify-record requested-update-interval restart-notification-recipients
    time-of-device-restart time-synchronization-interval trigger UTC-time-synchronization-recipients node-subtype node-type
    structured-object-list subordinate-annotations subordinate-list actual-shed-level duty-window expected-shed-level full-duty-baseline
    node-subtype node-type requested-shed-level shed-duration shed-level-descriptions shed-levels state-description - - - door-alarm-state
    door-extended-pulse-time door-members door-open-too-long-time door-pulse-time door-status door-unlock-delay-time lock-status
    masked-alarm-values secured-status - - - - - - - - absentee-limit access-alarm-events access-doors access-event
    access-event-authentication-factor access-event-credential access-event-time access-transaction-events accompaniment accompaniment-time
    activation-time active-authentication-policy assigned-access-rights authentication-factors authentication-policy-list
    authentication-policy-names authentication-status authorization-mode belongs-to credential-disable credential-status credentials
    credentials-in-zone days-remaining entry-points exit-points expiration-time extended-time-enable failed-attempt-events failed-attempts
    failed-attempts-time last-access-event last-access-point last-credential-added last-credential-added-time - - last-use-time lockout
    lockout-relinquish-time master-exemption max-failed-attempts members muster-point negative-access-rules number-of-authentication-policies
    occupancy-count occupancy-count-adjust occupancy-count-enable occupancy-exemption occupancy-lower-limit occupancy-lower-limit-enforced
    occupancy-state occupancy-upper-limit occupancy-upper-limit-enforced passback-exemption passback-mode passback-timeout
    positive-access-rules reason-for-disable supported-formats supported-format-classes threat-authority threat-level trace-flag
    transaction-notification-class user-external-identifier user-information-reference - - - - - user-name user-type uses-remaining zone-from
    zone-to access-event-tag global-identifier - - verification-time base-device-security-policy distribution-key-revision do-not-hide
    key-sets last-key-server network-access-security-policies packet-reorder-time security-pdu-timeout security-time-window
    supported-security-algorithms update-key-set-timeout backup-and-restore-state backup-preparation-time restore-completion-time
    restore-preparation-time bit-mask bit-text is-utc group-members group-member-names member-status-flags requested-update-interval
    covu-period covu-recipients event-message-texts event-message-texts-config event-detection-enable event-algorithm-inhibit
    event-algorithm-inhibit-ref time-delay-normal reliability-evaluation-inhibit fault-parameters fault-type local-forwarding-only
    process-identifier-filter subscribed-recipients port-filter authorization-exemptions allow-group-delay-inhibit channel-number
    control-groups execution-delay last-priority write-status property-list serial-number blink-warn-enable default-fade-time
    default-ramp-rate default-step-increment egress-time in-progress instantaneous-power lighting-command lighting-command-default-priority
    max-actual-value min-actual-value power transition egress-active interface-value fault-high-limit fault-low-limit low-diff-limit
    strike-count time-of-strike-count-reset default-timeout initial-timeout last-state-change state-change-values timer-running timer-state
    apdu-length bacnet-ip-address bacnet-ip-default-gateway bacnet-ip-dhcp-enable bacnet-ip-dhcp-lease-time
    bacnet-ip-dhcp-lease-time-remaining bacnet-ip-dhcp-server bacnet-ip-dns-server bacnet-ip-global-address bacnet-ip-mode
    bacnet-ip-multicast-address bacnet-ip-nat-traversal bacnet-ip-subnet-mask bacnet-ip-udp-port bbmd-accept-fd-registrations
    bbmd-broadcast-distribution-table bbmd-foreign-device-table changes-pending command fd-bbmd-address fd-subscription-lifetime link-speed
    link-speeds link-speed-autonegotiate mac-address network-interface-name network-number network-number-quality network-type routing-table
    virtual-mac-address-table command-time-array current-command-priority last-command-time value-source value-source-array bacnet-ipv6-mode
    ipv6-address ipv6-prefix-length bacnet-ipv6-udp-port ipv6-default-gateway bacnet-ipv6-multicast-address ipv6-dns-server
    ipv6-auto-addressing-enable ipv6-dhcp-lease-time ipv6-dhcp-lease-time-remaining ipv6-dhcp-server ipv6-zone-index assigned-landing-calls
    car-assigned-direction car-door-command car-door-status car-door-text car-door-zone car-drive-status car-load car-load-units car-mode
    car-moving-direction car-position elevator-group energy-meter energy-meter-ref escalator-mode fault-signals floor-text group-id -
    group-mode higher-deck installation-id landing-calls landing-call-control landing-door-status lower-deck machine-room-id making-car-call
    next-stopping-floor operation-direction passenger-alarm power-mode registered-car-call active-cov-multiple-subscriptions protocol-level
    reference-port deployed-profile-location profile-location tags subordinate-node-types subordinate-tags subordinate-relationship
    default-subordinate-relationship represents default-present-value present-stage stages stage-names target-references audit-source-reporter
    audit-level audit-notification-recipient audit-priority-filter auditable-operations delete-on-forward maximum-send-delay monitored-objects
    send-now floor-number device-uuid additional-reference-ports certificate-signing-request-file command-validation-result
    issuer-certificate-files""")
ERRORS = _named("""
    other authentication-failed configuration-in-progress device-busy dynamic-creation-not-supported file-access-denied
    incompatible-security-levels inconsistent-parameters inconsistent-selection-criterion invalid-data-type invalid-file-access-method
    invalid-file-start-position invalid-operator-name invalid-parameter-data-type invalid-time-stamp key-generation-error
    missing-required-parameter no-objects-of-specified-type no-space-for-object no-space-to-add-list-element no-space-to-write-property
    no-vt-sessions-available property-is-not-a-list object-deletion-not-permitted object-identifier-already-exists operational-problem
    password-failure read-access-denied security-not-supported service-request-denied timeout unknown-object unknown-property -
    unknown-vt-class unknown-vt-session unsupported-object-type value-out-of-range vt-session-already-closed vt-session-termination-failure
    write-access-denied character-set-not-supported invalid-array-index cov-subscription-failed not-cov-property
    optional-functionality-not-supported invalid-configuration-data datatype-not-supported duplicate-name duplicate-object-id
    property-is-not-an-array abort-buffer-overflow abort-invalid-apdu-in-this-state abort-preempted-by-higher-priority-task
    abort-segmentation-not-supported abort-proprietary abort-other invalid-tag network-down reject-buffer-overflow
    reject-inconsistent-parameters reject-invalid-parameter-data-type reject-invalid-tag reject-missing-required-parameter
    reject-parameter-out-of-range reject-too-many-arguments reject-undefined-enumeration reject-unrecognized-service reject-proprietary
    reject-other unknown-device unknown-route value-not-initialized invalid-event-state no-alarm-configured log-buffer-full
    logged-value-purged no-property-specified not-configured-for-triggered-logging unknown-subscription parameter-out-of-range
    list-element-not-found busy communication-disabled success access-denied bad-destination-address bad-destination-device-id bad-signature
    bad-source-address bad-timestamp cannot-use-key cannot-verify-message-id correct-key-revision destination-device-id-required
    duplicate-message encryption-not-configured encryption-required incorrect-key invalid-key-data key-update-in-progress malformed-message
    not-key-server security-not-configured source-security-required too-many-keys unknown-authentication-type unknown-key unknown-key-revision
    unknown-source-message not-router-to-dnet router-busy unknown-network-message message-too-long security-error addressing-error
    write-bdt-failed read-bdt-failed register-foreign-device-failed read-fdt-failed delete-fdt-entry-failed distribute-broadcast-failed
    unknown-file-size abort-apdu-too-long abort-application-exceeded-reply-time abort-out-of-resources abort-tsm-timeout
    abort-window-size-out-of-range file-full inconsistent-configuration inconsistent-object-type internal-error not-configured out-of-memory
    value-too-long abort-insufficient-security abort-security-error duplicate-entry invalid-value-in-this-state
    invalid-operation-in-this-state list-item-not-numbered list-item-not-timestamped invalid-data-encoding bvlc-function-unknown
    bvlc-proprietary-function-unknown header-encoding-error header-not-understood message-incomplete not-a-bacnet-sc-hub payload-expected
    unexpected-data node-duplicate-vmac http-unexpected-response-code http-no-upgrade http-resource-not-local http-proxy-authentication-failed
    http-response-timeout http-response-syntax-error http-response-value-error http-response-missing-header http-websocket-header-error
    http-upgrade-required http-upgrade-error http-temporary-unavailable http-not-a-server http-error websocket-scheme-not-supported
    websocket-unknown-control-message websocket-close-error websocket-closed-by-peer websocket-endpoint-leaves websocket-protocol-error
    websocket-data-not-accepted websocket-closed-abnormally websocket-data-inconsistent websocket-data-against-policy websocket-frame-too-long
    websocket-extension-missing websocket-request-unavailable websocket-error tls-client-certificate-error tls-server-certificate-error
    tls-client-authentication-failed tls-server-authentication-failed tls-client-certificate-expired tls-server-certificate-expired
    tls-client-certificate-revoked tls-server-certificate-revoked tls-error dns-unavailable dns-name-resolution-failed dns-resolver-failure
    dns-error tcp-connect-timeout tcp-connection-refused tcp-closed-by-local tcp-closed-other tcp-error ip-address-not-reachable ip-error
    certificate-expired certificate-invalid certificate-malformed certificate-revoked unknown-key referenced-port-in-error not-enabled
    adjust-scope-required auth-scope-required bind-scope-required config-scope-required control-scope-required extended-scope-required
    incorrect-client install-scope-required insufficient-scope no-default-scope no-policy revoked-token override-scope-required inactive-token
    unknown-audience unknown-client unknown-scope view-scope-required incorrect-audience incorrect-client-origin invalid-array-size
    incorrect-issuer invalid-token""")
REJECTS = _named("""
    other buffer-overflow inconsistent-parameters invalid-parameter-data-type invalid-tag missing-required-parameter parameter-out-of-range
    too-many-arguments undefined-enumeration unrecognized-service""")
ABORTS = _named("""
    other buffer-overflow invalid-apdu-in-this-state preempted-by-higher-priority-task segmentation-not-supported security-error
    insufficient-security window-size-out-of-range application-exceeded-reply-time out-of-resources tsm-timeout apdu-too-long""")


def reason(names: dict[int, str], number: int, word: str) -> str:
    """Why something was refused, in words: "write access denied"."""
    return names[number].replace("-", " ").replace("_", " ") if number in names else f"{word} {number}"


@lru_cache(maxsize=1)
def _vendors() -> dict[str, str]:
    with suppress(OSError, ValueError):
        return json.loads(Path(__file__).with_name("bacnet_vendors.json").read_text(encoding="utf-8"))
    return {}


def vendor_name(number: int) -> str:
    """The maker of a device by the number that ASHRAE gave it."""
    return _vendors().get(str(number), f"vendor {number}")
