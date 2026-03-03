# Error Codes

This file defines stable error codes for API responses.

## Authentication / RBAC

- `AUTH_UNAUTHORIZED`: Missing or invalid login state.
- `RBAC_FORBIDDEN`: User lacks required RBAC permission.
- `RBAC_NAMESPACE_DENIED`: Namespace not allowed by scope policy.
- `FILE_PERMISSION_DENIED`: File path denied by file ACL or RBAC.

## Files

- `FILE_NOT_FOUND`: Requested file/path does not exist.
- `FILE_INVALID_REQUEST`: Missing or invalid request fields.
- `FILE_READ_FAILED`: File read operation failed.
- `FILE_WRITE_FAILED`: File write/upload failed.
- `FILE_DELETE_FAILED`: File delete operation failed.
- `FILE_TOO_LARGE`: File exceeds configured read size limit.
- `FILE_LIST_FAILED`: Directory listing failed.
- `FILE_PREVIEW_UNSUPPORTED`: File type cannot be previewed inline.

## Jobs

- `JOB_TEMPLATE_REQUIRED`: `template_code` missing.
- `JOB_TEMPLATE_NOT_FOUND`: Unknown or disabled template.
- `JOB_TEMPLATE_PERMISSION_DENIED`: User cannot execute this template.
- `JOB_PARAMS_INVALID`: `params` must be an object.
- `JOB_EXECUTION_FAILED`: Runtime execution failed.
- `JOB_NEXT_RUN_INVALID`: `next_run_at` is not valid ISO datetime.
- `JOB_RUN_NOT_FOUND`: Run record does not exist.
- `JOB_RUN_FORBIDDEN`: Current user cannot access this run.
