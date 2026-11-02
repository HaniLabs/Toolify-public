//go:build darwin && cgo
#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <CoreServices/CoreServices.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "transport.h"
#include <stdatomic.h>
void *workflow_apple_cancel_new(void){ _Atomic(int) *p=malloc(sizeof(*p)); if(p)atomic_init(p,0); return p; }
void workflow_apple_cancel_set(void *state){ atomic_store((_Atomic(int) *)state,1); }
static BOOL canceled(void *state){return atomic_load((_Atomic(int) *)state)!=0;}

static BOOL bound(int pid,const char *identity,const char *bundle) {
 int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_PID,pid};struct kinfo_proc p={0};size_t size=sizeof(p);
 if(sysctl(mib,4,&p,&size,NULL,0)!=0||size!=sizeof(p)||p.kp_proc.p_pid!=pid||p.kp_eproc.e_ucred.cr_uid!=getuid()||p.kp_proc.p_stat==SZOMB)return NO;
 char current[128];snprintf(current,sizeof(current),"%d:%lld:%d",pid,(long long)p.kp_proc.p_starttime.tv_sec,p.kp_proc.p_starttime.tv_usec);
 if(strcmp(identity,current)!=0)return NO;
 NSRunningApplication *app=[NSRunningApplication runningApplicationWithProcessIdentifier:pid];
 return app&&!app.terminated&&[app.bundleIdentifier isEqualToString:[NSString stringWithUTF8String:bundle]];
}
// PSN is an application-instance address, avoiding PID reuse between a checked
// binding and dispatch. The API is deprecated but still public in the host SDK.
WorkflowAppleReply workflow_apple_call(void *cancel_state,int pid,const char *identity,const char *bundle,uint32_t event_class,uint32_t event_id,const char *input,int input_length,int max_reply,int send,int ask) {
 WorkflowAppleReply r={0};r.stage=1;
 @autoreleasepool {
  AEAddressDesc target={typeNull,NULL};AppleEvent event={typeNull,NULL},reply={typeNull,NULL};AEDesc value={typeNull,NULL};
  @try {
   if(canceled(cancel_state)){r.status=userCanceledErr;return r;}
   if(!bound(pid,identity,bundle)){r.status=-600;return r;}
   r.stage=2;ProcessSerialNumber psn={0};r.status=GetProcessForPID(pid,&psn);if(r.status)return r;
   r.serial_high=psn.highLongOfPSN;r.serial_low=psn.lowLongOfPSN;
   if(!bound(pid,identity,bundle)){r.status=-600;return r;}
   r.stage=3;r.status=AECreateDesc(typeProcessSerialNumber,&psn,sizeof(psn),&target);
   if(!r.status){r.stage=4;r.permission_checked=1;r.permission=AEDeterminePermissionToAutomateTarget(&target,event_class,event_id,ask);}
   if(canceled(cancel_state))r.status=userCanceledErr;
   if(!r.status&&!r.permission&&send){
    if(!bound(pid,identity,bundle)){r.status=-600;}
    else {
     r.stage=5;r.status=AECreateAppleEvent(event_class,event_id,&target,kAutoGenerateReturnID,kAnyTransactionID,&event);
     if(!r.status)r.status=AEPutParamPtr(&event,keyDirectObject,typeUTF8Text,input,input_length);
     if(!r.status&&canceled(cancel_state))r.status=userCanceledErr;
     if(!r.status){
      r.stage=6;r.dispatched=1;
      r.status=AESendMessage(&event,&reply,kAEWaitReply|kAENeverInteract|kAEDontReconnect,300);
     }
     if(!r.status){
      r.stage=7;SInt32 appError=0;DescType actual=typeNull;Size n=0;
      OSStatus e=AEGetParamPtr(&reply,keyErrorNumber,typeSInt32,&actual,&appError,sizeof(appError),&n);
      if(e!=errAEDescNotFound&&(e||actual!=typeSInt32||n!=sizeof(appError)))r.status=e?e:errAEWrongDataType;
      else r.application_error=appError;
     }
     if(!r.status&&!r.application_error){
      r.stage=8;DescType sourceType=typeNull;Size sourceSize=0;
      r.status=AESizeOfParam(&reply,keyDirectObject,&sourceType,&sourceSize);
      r.reply_type=sourceType;r.reply_source_bytes=(int)sourceSize;
      if(!r.status&&(sourceSize<0||sourceSize>2*max_reply))r.status=errAEBufferTooSmall;
      if(!r.status&&sourceType!=typeUTF8Text&&sourceType!=typeUnicodeText)r.status=errAEWrongDataType;
      if(!r.status){r.stage=9;r.status=AEGetParamDesc(&reply,keyDirectObject,typeUTF8Text,&value);}
      if(!r.status){
       r.stage=10;Size n=AEGetDescDataSize(&value);
       if(n<2||n>max_reply)r.status=errAEBufferTooSmall;
       else {r.data=malloc(n);if(!r.data)r.status=memFullErr;else {r.status=AEGetDescData(&value,r.data,n);r.length=(int)n;}}
      }
     }
    }
   }
   if(!bound(pid,identity,bundle)){r.status=-600;}
   pid_t resolved=0;if(GetProcessPID(&psn,&resolved)!=noErr||resolved!=pid)r.status=-600;
  } @catch(NSException *exception){r.status=-2700;}
  @finally {AEDisposeDesc(&value);AEDisposeDesc(&reply);AEDisposeDesc(&event);AEDisposeDesc(&target);}
 }
 return r;
}
