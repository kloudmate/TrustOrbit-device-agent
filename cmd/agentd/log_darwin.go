package main

/*
#include <stdlib.h>
#include <os/log.h>

static os_log_t agent_log(void) {
	static os_log_t log;
	if (log == NULL) log = os_log_create("com.kloudmate.trustorbit.agent", "service");
	return log;
}

static void agent_log_line(int level, const char *line) {
	os_log_type_t type = level >= 8 ? OS_LOG_TYPE_ERROR : (level >= 4 ? OS_LOG_TYPE_DEFAULT : OS_LOG_TYPE_INFO);
	os_log_with_type(agent_log(), type, "%{public}s", line);
}
*/
import "C"

import (
	"log/slog"
	"sync"
	"unsafe"
)

var logMu sync.Mutex

// newLogHandler logs to the unified log under the subsystem of the agent.
func newLogHandler() slog.Handler {
	return &lineHandler{write: func(level slog.Level, line string) {
		text := C.CString(line)
		defer C.free(unsafe.Pointer(text))
		logMu.Lock()
		defer logMu.Unlock()
		C.agent_log_line(C.int(level), text)
	}}
}
