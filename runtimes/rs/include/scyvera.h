/*
 * scyvera core C ABI v1 (RFC 0007, CP-1).
 *
 * Ownership:
 *   - Enforcer handles are opaque uint64_t values owned by the caller. Create
 *     with scyvera_enforcer_load_file or scyvera_enforcer_from_declaration and
 *     release with scyvera_enforcer_free. Handle 0 is never valid.
 *   - ScyveraBuffer outputs are caller-owned and must be released with
 *     scyvera_buffer_free (idempotent; frees and zeroes the struct).
 *   - Input pointers are borrowed for the duration of the call only. Strings
 *     are UTF-8 with explicit byte lengths. A NULL pointer with length 0 is an
 *     empty input unless documented as nullable.
 *
 * Errors:
 *   - Every export returns uint32_t status: 0 OK, 1 core/policy error,
 *     2 invalid argument / ABI misuse, 3 a panic was contained.
 *   - scyvera_last_error_json returns the calling thread's latest error as
 *     JSON (or the text "null" when no error is set). Do not retain pointers.
 *   - No Rust panic crosses this boundary.
 *
 * Versioning:
 *   - scyvera_abi_version returns SCYVERA_ABI_VERSION (currently 1).
 *   - Experimental RFC 0009 (delegation) and RFC 0010 (signed tokens) APIs are
 *     intentionally NOT exposed in ABI v1. New functions may be added with new
 *     symbol names; existing signatures are frozen for the life of v1.
 */
#ifndef SCYVERA_H
#define SCYVERA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SCYVERA_ABI_VERSION 1u

#define SCYVERA_STATUS_OK 0u
#define SCYVERA_STATUS_ERROR 1u
#define SCYVERA_STATUS_INVALID_ARGUMENT 2u
#define SCYVERA_STATUS_PANIC 3u

/* clock_kind values for gate/decide */
#define SCYVERA_CLOCK_SYSTEM 0u
#define SCYVERA_CLOCK_READING 1u
#define SCYVERA_CLOCK_FAILURE 2u

typedef struct ScyveraBuffer {
    uint8_t *ptr;
    size_t len;
} ScyveraBuffer;

/* ---- version, digest, core metadata ---- */

uint32_t scyvera_abi_version(void);

uint32_t scyvera_core_version(ScyveraBuffer *out);

uint32_t scyvera_source_digest(ScyveraBuffer *out);

uint32_t scyvera_core_info_json(ScyveraBuffer *out);

uint32_t scyvera_last_error_json(ScyveraBuffer *out);

void scyvera_buffer_free(ScyveraBuffer *buffer);

/* ---- contract validation and enforcer lifecycle ---- */

uint32_t scyvera_validate_contract_file(const uint8_t *path, size_t path_len);

uint32_t scyvera_enforcer_load_file(const uint8_t *path, size_t path_len,
                                    const uint8_t *mode, size_t mode_len,
                                    uint64_t *out_handle);

/* declaration is a UTF-8 JSON object; allow_unsealed_reseal is 0 or 1. */
uint32_t scyvera_enforcer_from_declaration(const uint8_t *declaration,
                                           size_t declaration_len,
                                           uint32_t allow_unsealed_reseal,
                                           uint64_t *out_handle);

uint32_t scyvera_enforcer_free(uint64_t handle);

/* ---- enforcer inspection ---- */

uint32_t scyvera_enforcer_info_json(uint64_t handle, ScyveraBuffer *out);

uint32_t scyvera_enforcer_contract_json(uint64_t handle, ScyveraBuffer *out);

uint32_t scyvera_enforcer_hash(uint64_t handle, ScyveraBuffer *out);

uint32_t scyvera_enforcer_mode(uint64_t handle, ScyveraBuffer *out);

uint32_t scyvera_enforcer_guardrails_json(uint64_t handle, ScyveraBuffer *out);

uint32_t scyvera_enforcer_is_provisional(uint64_t handle, uint32_t *out);

uint32_t scyvera_enforcer_verify_integrity(uint64_t handle);

uint32_t scyvera_enforcer_audit_log_json(uint64_t handle, ScyveraBuffer *out);

/* ---- gate, decide, and approval ---- */

/*
 * clock_kind selects guardrail clock behavior:
 *   0: use the core's system clock (clock_micros/clock_error ignored/null)
 *   1: use clock_micros (microseconds since Unix epoch)
 *   2: clock failed; clock_error (UTF-8) describes the failure
 */
uint32_t scyvera_enforcer_gate(uint64_t handle,
                               const uint8_t *action, size_t action_len,
                               const uint8_t *action_type, size_t action_type_len,
                               uint32_t clock_kind, int64_t clock_micros,
                               const uint8_t *clock_error, size_t clock_error_len);

/* out is a JSON object: {"decision": "...", "error": <error or null>} */
uint32_t scyvera_enforcer_decide(uint64_t handle,
                                 const uint8_t *action, size_t action_len,
                                 const uint8_t *action_type, size_t action_type_len,
                                 uint32_t clock_kind, int64_t clock_micros,
                                 const uint8_t *clock_error, size_t clock_error_len,
                                 ScyveraBuffer *out);

uint32_t scyvera_enforcer_approve(uint64_t handle,
                                  const uint8_t *action, size_t action_len,
                                  const uint8_t *token, size_t token_len);

/* ---- trace conversion and normalization ---- */

/* node_id is nullable: NULL pointer (with length 0) means JSON null. */
uint32_t scyvera_trace_from_audit_json(const uint8_t *audit_json, size_t audit_len,
                                       const uint8_t *node_id, size_t node_id_len,
                                       const uint8_t *contract_hash,
                                       size_t contract_hash_len,
                                       ScyveraBuffer *out);

uint32_t scyvera_audit_from_trace_json(const uint8_t *trace_json, size_t trace_len,
                                       ScyveraBuffer *out);

uint32_t scyvera_trace_jsonl_normalize(const uint8_t *jsonl, size_t jsonl_len,
                                       ScyveraBuffer *out);

/* ---- shared conformance vector runner ---- */

/* category is nullable: NULL pointer (with length 0) runs all categories. */
uint32_t scyvera_vectors_run(const uint8_t *root, size_t root_len,
                             const uint8_t *category, size_t category_len,
                             ScyveraBuffer *out);

#ifdef __cplusplus
}
#endif

#endif /* SCYVERA_H */
