# NSGI: Native Web Server Gateway Interface

A language-agnostic gateway interface protocol over C ABI. This crate provides the `#![no_std]`, zero-dependency Rust definitions of the NSGI protocol types and function signatures, and their C header.

## Types

| Type | Role |
| ---- | ---- |
| `NsgiAddr` | A transport address in binary form |
| `NsgiVar` | A single host variable name/value pair |
| `NsgiHeader` | A single HTTP header name/value pair |
| `NsgiRequest` | HTTP request passed from host to application |
| `NsgiResponse` | HTTP response passed from application to host |
| `NsgiSetting` | A single mount setting name/value pair |
| `NsgiPending` | Cancellation registration the application writes when it defers the response |
| `NsgiOpenMount` | Type alias for the `nsgi_open_mount` mount open signature |
| `NsgiOpenConnection` | Type alias for the `nsgi_open_connection` connection open signature |
| `NsgiApp` | Type alias for the `nsgi_handle` entry point signature |
| `NsgiFreeResponse` | Type alias for the `nsgi_free_response` cleanup signature |
| `NsgiCloseConnection` | Type alias for the `nsgi_close_connection` connection close signature |
| `NsgiCloseMount` | Type alias for the `nsgi_close_mount` mount close signature |
| `NsgiWake` | Type alias for the wakeup callback passed to `NsgiReadRequestBody`, `NsgiReadTunnel` and `NsgiReadResponseBody` |
| `NsgiReadRequestBody` | Type alias for the host request body read callback carried on `NsgiRequest` |
| `NsgiReadRequestTrailers` | Type alias for the host request trailers read callback carried on `NsgiRequest` |
| `NsgiReadTunnel` | Type alias for the host tunnel read callback carried on `NsgiRequest` |
| `NsgiInform` | Type alias for the host interim response callback carried on `NsgiRequest` |
| `NsgiRespond` | Type alias for the host response completion callback carried on `NsgiRequest` |
| `NsgiReadResponseBody` | Type alias for the application response body read callback carried on `NsgiResponse` |
| `NsgiReadResponseTrailers` | Type alias for the application response trailers read callback carried on `NsgiResponse` |
| `NsgiCancel` | Type alias for the application cancellation callback carried on `NsgiPending` |

## License

MIT
