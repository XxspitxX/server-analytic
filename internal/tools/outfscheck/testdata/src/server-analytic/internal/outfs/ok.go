package outfs

import "os"

func f() { _ = os.WriteFile("x", nil, 0o600) }
