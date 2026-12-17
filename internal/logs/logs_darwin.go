package logs

/*
#include <stdlib.h>
#include <os/log.h>

static os_log_t agent_log(const char *category) {
	return os_log_create("com.kloudmate.trustorbit.agent", category);
}

static void agent_log_line(os_log_t log, int level, const char *line) {
	os_log_type_t type = level >= 8 ? OS_LOG_TYPE_ERROR : (level >= 4 ? OS_LOG_TYPE_DEFAULT : OS_LOG_TYPE_INFO);
	os_log_with_type(log, type, "%{public}s", line);
}
*/
import "C"

import (
	"log/slog"
	"sync"
	"unsafe"
)

var logMu sync.Mutex

// New logs to the unified log under the subsystem of the agent, with the part as the category.
func New(part Part) slog.Handler {
	category := C.CString(string(part))
	defer C.free(unsafe.Pointer(category))
	log := C.agent_log(category)
	return &lineHandler{write: func(level slog.Level, line string) {
		text := C.CString(line)
		defer C.free(unsafe.Pointer(text))
		logMu.Lock()
		defer logMu.Unlock()
		C.agent_log_line(log, C.int(level), text)
	}}
}
