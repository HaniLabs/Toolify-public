//go:build darwin && cgo

#import <Foundation/Foundation.h>
#import <OSLog/OSLog.h>
#include <stdlib.h>
#include <string.h>

// No subprocess or UI actuator. The returned buffer is owned by the caller.
// OSLogStore is a snapshot, not a lossless stream. Do not request private-data
// settings or change host logging configuration.
char *workflow_log_snapshot(int pid, double start, double end) {
 @autoreleasepool {
  @try {
   NSError *error = nil;
   OSLogStore *store = [OSLogStore localStoreAndReturnError:&error];
   if (!store) return strdup("{\"error\":\"local_store_unavailable\"}");
   NSDate *from = [NSDate dateWithTimeIntervalSince1970:start];
   NSDate *to = [NSDate dateWithTimeIntervalSince1970:end];
   NSPredicate *filter = [NSPredicate predicateWithFormat:@"processIdentifier == %d AND date >= %@ AND date <= %@", pid, from, to];
   OSLogEnumerator *entries = [store entriesEnumeratorWithOptions:0 position:[store positionWithDate:from] predicate:filter error:&error];
   if (!entries) return strdup("{\"error\":\"enumerator_unavailable\"}");
   NSMutableArray *rows = [NSMutableArray array];
   NSUInteger scanned = 0, bytes = 0, oversized = 0, unsupported = 0;
   BOOL limited = NO;
   NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + 3;
   for (OSLogEntry *entry in entries) {
    @autoreleasepool {
     if (++scanned > 4096 || NSProcessInfo.processInfo.systemUptime > deadline) { limited = YES; break; }
     if (![entry conformsToProtocol:@protocol(OSLogEntryFromProcess)] ||
         (![entry isKindOfClass:OSLogEntryLog.class] && ![entry isKindOfClass:OSLogEntrySignpost.class] && ![entry isKindOfClass:OSLogEntryActivity.class])) { unsupported++; continue; }
     id<OSLogEntryFromProcess> process = (id)entry;
     id<OSLogEntryWithPayload> payload = [entry conformsToProtocol:@protocol(OSLogEntryWithPayload)] ? (id)entry : nil;
     // Defense in depth: filtering alone does not establish attribution.
     if (process.processIdentifier != pid || [entry.date compare:from] == NSOrderedAscending || [entry.date compare:to] == NSOrderedDescending) return strdup("{\"error\":\"source_scope_mismatch\"}");
     NSMutableDictionary *row = [@{@"pid":@(process.processIdentifier), @"timestamp":@(entry.date.timeIntervalSince1970),
       @"tid":[NSString stringWithFormat:@"%llu", process.threadIdentifier],
       @"activity_id":[NSString stringWithFormat:@"%llu", process.activityIdentifier],
       @"subsystem":payload.subsystem ?: @"", @"category":payload.category ?: @"",
       @"message":entry.composedMessage ?: @"", @"format":payload.formatString ?: @"",
       @"sender":process.sender ?: @"", @"store_category":@(entry.storeCategory)} mutableCopy];
     if ([entry isKindOfClass:OSLogEntrySignpost.class]) {
      OSLogEntrySignpost *s = (id)entry;
      row[@"kind"] = @"signpost"; row[@"signpost_id"] = [NSString stringWithFormat:@"%llu", s.signpostIdentifier];
      row[@"signpost_type"] = @(s.signpostType); row[@"signpost_name"] = s.signpostName ?: @"";
     } else if ([entry isKindOfClass:OSLogEntryActivity.class]) {
      row[@"kind"] = @"activity"; row[@"parent_activity_id"] = [NSString stringWithFormat:@"%llu", ((OSLogEntryActivity *)entry).parentActivityIdentifier];
     } else { row[@"kind"] = @"log"; row[@"level"] = @(((OSLogEntryLog *)entry).level); }
     NSData *data = [NSJSONSerialization dataWithJSONObject:row options:NSJSONWritingSortedKeys error:&error];
     if (!data) return strdup("{\"error\":\"serialization_failed\"}");
     if (data.length > 32768) { oversized++; continue; }
     if (bytes + data.length > 8 * 1024 * 1024) { limited = YES; break; }
     bytes += data.length;
     [rows addObject:row];
    }
   }
   NSData *data = [NSJSONSerialization dataWithJSONObject:@{@"rows":rows, @"limited":@(limited), @"oversized":@(oversized), @"unsupported":@(unsupported)} options:0 error:&error];
   if (!data) return strdup("{\"error\":\"serialization_failed\"}");
   char *result = malloc(data.length + 1);
   if (!result) return NULL;
   memcpy(result, data.bytes, data.length); result[data.length] = 0;
   return result;
  } @catch (NSException *exception) { return strdup("{\"error\":\"framework_exception\"}"); }
 }
}
