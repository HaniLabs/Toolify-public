"""Bounded observations of the AOSP KeyguardServiceDelegate dump contract.

Unknown vendor/OS formats do not establish readiness. No unlock, wake, trust or
authentication operation is performed. These observations are not an atomic
lock against a later screen-state change.
"""


def parse_readiness(raw):
    result = {'source': 'dumpsys window policy / KeyguardServiceDelegate',
              'status': 'unavailable', 'ready': False,
              'reason': 'unrecognized_readiness_observation'}
    if not isinstance(raw, str) or len(raw.encode()) > 2 << 20:
        return result
    lines = raw.splitlines()
    sections = [i for i, line in enumerate(lines) if line.strip() == 'KeyguardServiceDelegate']
    if len(sections) != 1:
        return result
    index = sections[0]
    heading = lines[index]
    prefix = heading[:len(heading)-len(heading.lstrip(' '))] + '  '
    values = {}
    accepted = {
        'showing': {'true', 'false'},
        'inputRestricted': {'true', 'false'},
        'screenState': {'SCREEN_STATE_OFF', 'SCREEN_STATE_TURNING_ON', 'SCREEN_STATE_ON', 'SCREEN_STATE_TURNING_OFF'},
        'interactiveState': {'INTERACTIVE_STATE_SLEEP', 'INTERACTIVE_STATE_WAKING', 'INTERACTIVE_STATE_AWAKE', 'INTERACTIVE_STATE_GOING_TO_SLEEP'},
    }
    for line in lines[index+1:]:
        if line.strip() and len(line)-len(line.lstrip(' ')) < len(prefix):
            break
        if not line.startswith(prefix):
            continue
        field, separator, value = line[len(prefix):].partition('=')
        if field not in accepted:
            continue
        if not separator or field in values or value not in accepted[field]:
            return result
        values[field] = value
    if set(values) != set(accepted):
        return result
    result.update(status='observed', keyguard_showing=values['showing']=='true',
                  input_restricted=values['inputRestricted']=='true',
                  screen_state=values['screenState'], interactive_state=values['interactiveState'])
    ready = values['showing']=='false' and values['inputRestricted']=='false' and values['screenState']=='SCREEN_STATE_ON' and values['interactiveState']=='INTERACTIVE_STATE_AWAKE'
    result.update(ready=ready, reason='ready' if ready else 'owner_wake_or_unlock_required')
    return result
