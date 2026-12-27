from . import cookies, cors, files, headers, methods, tls

ALL_CHECKS = {
    "headers": headers.check,
    "cookies": cookies.check,
    "cors": cors.check,
    "methods": methods.check,
    "files": files.check,
    "tls": tls.check,
}
