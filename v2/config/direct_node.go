package config

import "strings"

// DirectNodeTagPrefix marks a direct node: an exit with its own server that
// egresses there instead of routing through the tier's hub. The middleware
// emits at most one, always last, with the same tag and server in the primary
// and standby configs (MW-REFERRAL-CODE-CLIENT-HANDOVER.md §5.1).
//
// The app keeps the same literal in lib/features/profile/model/direct_node.dart,
// and a design test on each side pins it, so the two cannot drift apart.
const DirectNodeTagPrefix = "EXIT-[SPECIAL]"

// isDirectNodeTag reports whether an outbound tag names a direct node.
func isDirectNodeTag(tag string) bool {
	return strings.HasPrefix(tag, DirectNodeTagPrefix)
}

// fastestCandidates returns the exits the "Fastest server" group may choose
// from: every exit except direct nodes.
//
// A direct node does not go through the hub, so it measures something else.
// Letting the group choose it silently moved users off the hub whenever the hub
// died, with no failover and nothing reported, and kept them there afterwards
// because of the group's tolerance. It stays in the selector, where a user can
// pick it by hand.
//
// When every exit is a direct node there is nothing else to choose from, so
// the group gets all of them rather than none (an empty group fails to start).
func fastestCandidates(tags []string) []string {
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		if !isDirectNodeTag(tag) {
			out = append(out, tag)
		}
	}
	if len(out) == 0 {
		return tags
	}
	return out
}
