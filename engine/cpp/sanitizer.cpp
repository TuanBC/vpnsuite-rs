// Only in builds with ENGINE_SANITIZE, which are for tests. The engine has no
// terminal and may run as another user, so each finding goes to a file of its own,
// /tmp/ovpn3-sanitizer.PID, and ends the process.
extern "C" const char *__asan_default_options()
{
    return "log_path=/tmp/ovpn3-sanitizer:abort_on_error=1";
}

extern "C" const char *__ubsan_default_options()
{
    return "log_path=/tmp/ovpn3-sanitizer:halt_on_error=1:print_stacktrace=1";
}
