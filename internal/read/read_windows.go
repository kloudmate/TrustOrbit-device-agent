package read

import (
	"context"
	"errors"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// FallbackIDPath keeps the random device ID of a laptop with a placeholder UUID.
const FallbackIDPath = `C:\ProgramData\TrustOrbit\device-id`

var errWindowsPart = errors.New("the Windows reads are not in this build")

func PlatformUUID(context.Context) (string, error) { return "", errWindowsPart }

func Read(context.Context) (report.Reads, error) { return report.Reads{}, errWindowsPart }
