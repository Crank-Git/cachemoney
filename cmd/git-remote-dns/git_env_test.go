package main

import "os"

// Git commands start `git maintenance` when they finish, by default in the
// background, where it can delete packs while a test is still reading or
// removing the repository. Run it in the foreground instead.
func init() {
	os.Setenv("GIT_CONFIG_COUNT", "1")
	os.Setenv("GIT_CONFIG_KEY_0", "gc.autoDetach")
	os.Setenv("GIT_CONFIG_VALUE_0", "false")
}
