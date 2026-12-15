package channel

import "errors"

var errWindowsPart = errors.New("the Windows channel is not in this build")

func InstalledRules() Rules { return Rules{} }

func Listen() (Listener, error) { return nil, errWindowsPart }

func Dial() (ClientConn, error) { return nil, errWindowsPart }
