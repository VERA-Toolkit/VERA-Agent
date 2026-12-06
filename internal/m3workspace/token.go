// SPDX-License-Identifier: Apache-2.0

package m3workspace

// maxTaskIDBytes bounds one host-supplied task identifier.
const maxTaskIDBytes = 64

// ValidTaskID reports whether value is a well-formed M3 task identifier. It is
// the single lexical rule for a task ID: the workspace host validates the TaskID
// of a task specification with it, and the fixed-verification layer reuses it
// when it registers and matches an unresolved responsibility. Because both
// layers call this one function, a task ID accepted by Host.Open can always be
// registered as unknown and vice versa, including mixed-case IDs.
//
// The shape is 1-64 characters of [A-Za-z0-9._-]; "." and ".." are refused
// because a task ID is also used in a worktree directory name and must never be
// a path.
func ValidTaskID(value string) bool {
	if value == "" || len(value) > maxTaskIDBytes || value == "." || value == ".." {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '.', character == '_', character == '-':
		default:
			return false
		}
	}
	return true
}
