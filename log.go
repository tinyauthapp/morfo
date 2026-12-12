package morfo

type Logger interface {
	Error(args ...any)
	Errorf(format string, args ...any)
	Warn(args ...any)
	Warnf(format string, args ...any)
	Info(args ...any)
	Infof(format string, args ...any)
	Debug(args ...any)
	Debugf(format string, args ...any)
}

type emptyLogger struct{}

func newEmptyLogger() emptyLogger {
	return emptyLogger{}
}

func (emptyLogger) Error(args ...any)                 {}
func (emptyLogger) Errorf(format string, args ...any) {}
func (emptyLogger) Warn(args ...any)                  {}
func (emptyLogger) Warnf(format string, args ...any)  {}
func (emptyLogger) Info(args ...any)                  {}
func (emptyLogger) Infof(format string, args ...any)  {}
func (emptyLogger) Debug(args ...any)                 {}
func (emptyLogger) Debugf(format string, args ...any) {}
