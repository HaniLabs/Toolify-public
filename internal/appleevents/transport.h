#ifndef WORKFLOW_APPLE_EVENTS_H
#define WORKFLOW_APPLE_EVENTS_H
#include <stdint.h>
typedef struct {
 int status, permission, permission_checked, application_error, dispatched;
 uint32_t serial_high,serial_low,reply_type;
 int stage,reply_source_bytes;
 char *data;
 int length;
} WorkflowAppleReply;
void *workflow_apple_cancel_new(void);
void workflow_apple_cancel_set(void *state);
WorkflowAppleReply workflow_apple_call(void *cancel_state,int pid,const char *identity,const char *bundle,uint32_t event_class,uint32_t event_id,const char *input,int input_length,int max_reply,int send,int ask);
#endif
