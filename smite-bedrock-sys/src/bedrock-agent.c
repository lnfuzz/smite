#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <unistd.h>

#include "libvmcall.h"

#ifndef TARGET_MAP_SIZE
#define TARGET_MAP_SIZE 0
#endif

// One slot, the smallest fuzz-input buffer bedrock accepts. Like AFL++'s
// MAX_FILE, it bounds the input size.
#define INPUT_BUFFER_SIZE VMCALL_FEEDBACK_BUFFER_MAX_SIZE
#define INPUT_CAPACITY (INPUT_BUFFER_SIZE - VMCALL_FUZZ_INPUT_HEADER_LEN)

// The host finds the coverage map by this id.
#define COVERAGE_BUFFER_ID "cov-afl"

// Header of the fuzz-input buffer, see VMCALL_FUZZ_INPUT_* in libvmcall.h.
struct fuzz_header {
  uint64_t result;   // host: input length
  uint64_t status;   // guest: VMCALL_FUZZ_STATUS_* of the test case
  uint64_t aux;      // guest: failure message length
  uint64_t reserved;
};

static volatile struct fuzz_header *header = NULL;
static uint8_t *payload = NULL;
static uint8_t *trace_buffer = NULL;
static size_t trace_buffer_size = 0;

/** Write a line to stderr, which init points at the host's serial console. */
void bedrock_println(const char *message, size_t size) {
  (void)!write(STDERR_FILENO, message, size);
  (void)!write(STDERR_FILENO, "\n", 1);
}

/** Log `reason` and shut the VM down. The host sees the shutdown. */
static void bedrock_abort(const char *reason) {
  bedrock_println(reason, strlen(reason));
  vmcall_shutdown();
  abort();
}

/** Abort if `ret` is one of the VMCALL_FB_ERR_* registration failures. */
static void check_registration(vmcall_u64 ret, const char *buffer) {
  const char *error;
  switch (ret) {
  case VMCALL_FB_ERR_BAD_SIZE:
    error = "bad size";
    break;
  case VMCALL_FB_ERR_BAD_ID_LEN:
    error = "bad id length";
    break;
  case VMCALL_FB_ERR_ID_NOT_RESIDENT:
    error = "id page not resident";
    break;
  case VMCALL_FB_ERR_BUFFER_NOT_RESIDENT:
    error = "buffer not resident";
    break;
  case VMCALL_FB_ERR_NO_SLOTS:
    error = "no slots left";
    break;
  default:
    return;
  }
  char message[128];
  snprintf(message, sizeof(message), "bedrock: %s registration failed: %s",
           buffer, error);
  bedrock_abort(message);
}

/** Create and register the coverage map, then tell the host the guest is up.
 * Returns the largest input the agent accepts.
 *
 * Exports __AFL_SHM_ID and AFL_MAP_SIZE so targets spawned afterwards attach
 * to the map. */
size_t bedrock_init(void) {
  static int done = 0;
  if (done) {
    bedrock_abort("bedrock: bedrock_init called twice");
  }
  done = 1;

  size_t size = TARGET_MAP_SIZE;
  if (size == 0) {
    bedrock_abort("bedrock: coverage map size unknown: build with "
                  "TARGET_MAP_SIZE or TARGET_PATH set");
  }

  int shmid = shmget(IPC_PRIVATE, size, IPC_CREAT | 0666);
  if (shmid == -1) {
    bedrock_abort("bedrock: shmget of the coverage map failed");
  }
  trace_buffer = (uint8_t *)shmat(shmid, NULL, 0);
  if (trace_buffer == (void *)-1) {
    bedrock_abort("bedrock: shmat of the coverage map failed");
  }
  trace_buffer_size = size;

  // Bedrock translates the buffer by walking the page tables and cannot fault
  // pages in, so touch and pin them first.
  memset(trace_buffer, 0, size);
  if (mlock(trace_buffer, size) != 0) {
    bedrock_abort("bedrock: mlock of the coverage map failed");
  }
  // On the stack for the same reason: a .rodata page may not be resident.
  char id[] = COVERAGE_BUFFER_ID;
  check_registration(
      vmcall_register_feedback_buffer(trace_buffer, size, id, sizeof(id) - 1),
      "coverage map");

  char value[24];
  snprintf(value, sizeof(value), "%d", shmid);
  setenv("__AFL_SHM_ID", value, 1);
  snprintf(value, sizeof(value), "%zu", size);
  setenv("AFL_MAP_SIZE", value, 1);

  vmcall_ready();
  return INPUT_CAPACITY;
}

/** Copy the next fuzz input into `data` and return its size.
 *
 * The host checkpoints the VM inside this call and resumes every test case
 * from it, so it returns once per forked VM. */
size_t bedrock_get_fuzz_input(uint8_t *data, size_t max_size) {
  void *buffer = mmap(NULL, INPUT_BUFFER_SIZE, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (buffer == MAP_FAILED) {
    bedrock_abort("bedrock: mmap of the input buffer failed");
  }
  memset(buffer, 0, INPUT_BUFFER_SIZE);
  if (mlock(buffer, INPUT_BUFFER_SIZE) != 0) {
    bedrock_abort("bedrock: mlock of the input buffer failed");
  }
  check_registration(
      vmcall_register_fuzz_input_buffer(buffer, INPUT_BUFFER_SIZE),
      "input buffer");
  header = buffer;
  payload = (uint8_t *)buffer + VMCALL_FUZZ_INPUT_HEADER_LEN;

  // Drop setup coverage. Racy like Nyx: a target thread may still write
  // before the checkpoint.
  memset(trace_buffer, 0, trace_buffer_size);

  vmcall_fuzz_next_input();

  trace_buffer[0] = 1;

  uint64_t len = header->result;
  if (len > INPUT_CAPACITY) {
    bedrock_abort("bedrock: host input length exceeds the input buffer");
  }
  size_t n = len < max_size ? (size_t)len : max_size;
  memcpy(data, payload, n);
  return n;
}

/** Hand the test case's outcome to the host, which ends the forked VM. */
static void report(uint64_t status) {
  if (header == NULL) {
    bedrock_abort("bedrock: scenario ended before requesting an input");
  }
  header->status = status;
  vmcall_fuzz_next_input();
  bedrock_abort("bedrock: host resumed a finished test case");
}

/** Fail the test case with `message`. Before the first input there is no test
 * case, so the message goes to the console and the VM shuts down. */
void bedrock_fail(const char *message) {
  size_t len = message ? strlen(message) : 0;
  if (header == NULL) {
    bedrock_println(message ? message : "", len);
    bedrock_abort("bedrock: scenario failed before requesting an input");
  }
  if (len > INPUT_CAPACITY) {
    len = INPUT_CAPACITY;
  }
  memcpy(payload, message, len);
  header->aux = len;
  report(VMCALL_FUZZ_STATUS_FAIL);
}

/** Skip the test case: its coverage is discarded. */
void bedrock_skip(void) {
  // Racy like nyx_skip: a target may still write to the map after this.
  memset(trace_buffer, 0, trace_buffer_size);
  trace_buffer[0] = 1;
  report(VMCALL_FUZZ_STATUS_SKIP);
}

/** End the test case successfully. */
void bedrock_release(void) { report(VMCALL_FUZZ_STATUS_OK); }
