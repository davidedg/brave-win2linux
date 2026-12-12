"""Source -> destination matching (preselection, never forcing).

The tool helps, it does not decide: it proposes the most likely destination and
says how safe the match is, but the user always chooses. No Linux profile is
touched until the user confirms.
"""

from .model import Match


def _norm(name):
    return (name or "").strip().casefold()


def best_match(win_profile, dest_profiles):
    """Destination proposed for a Windows profile, among the existing ones.

    Order of preference:
      1. same folder (Default<->Default, Profile 1<->Profile 1): a reliable,
         language-independent signal -> safe match;
      2. same shown name, if the pairing is unique and neither name is automatic
         -> safe; if a name is automatic or several destinations share that name
         -> proposed but to be confirmed;
      3. no signal -> preselect 'Default' (or the first) to be confirmed.
    """
    if not dest_profiles:
        return Match(dest=None, confident=False,
                     reason="no destination profile: start Brave Origin once")

    by_dir = {d.dir_name: d for d in dest_profiles}
    if win_profile.dir_name in by_dir:
        return Match(dest=by_dir[win_profile.dir_name], confident=True,
                     reason="same folder (%s)" % win_profile.dir_name)

    key = _norm(win_profile.display_name)
    same_name = [d for d in dest_profiles if _norm(d.display_name) == key]
    if len(same_name) == 1 and not win_profile.auto_name and not same_name[0].auto_name:
        return Match(dest=same_name[0], confident=True,
                     reason="same name (%s)" % win_profile.display_name)
    if same_name:
        d = same_name[0]
        why = "several profiles with the same name" if len(same_name) > 1 else "automatic name, not reliable"
        return Match(dest=d, confident=False,
                     reason="similar name (%s) but %s: confirm" % (win_profile.display_name, why))

    fallback = by_dir.get("Default", dest_profiles[0])
    return Match(dest=fallback, confident=False,
                 reason="no match: proposing %s, check" % fallback.dir_name)
