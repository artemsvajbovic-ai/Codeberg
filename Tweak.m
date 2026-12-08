#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <execinfo.h>
#include <signal.h>

static NSMutableDictionary<NSString *, NSValue *> *gOrigDidReceiveMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDidCompleteMap = nil;
static NSMutableDictionary<NSString *, NSMutableData *> *gTaskBuffers = nil;
static NSMutableSet<NSString *> *gSwizzledDelegateClasses = nil;
static NSLock *gLock = nil;

static id (*orig_dataTaskWithRequest)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *));
static id (*orig_dataTaskWithRequestNoBlock)(id, SEL, NSURLRequest *);
static id (*orig_uploadTaskWithRequestFromData)(id, SEL, NSURLRequest *, NSData *);
static id (*orig_sessionWithConfig)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *);
static id (*orig_wsTaskWithURL)(id, SEL, NSURL *);
static id (*orig_wsTaskWithRequest)(id, SEL, NSURLRequest *);
static void (*orig_wsSendMessage)(id, SEL, NSURLSessionWebSocketMessage *, void (^)(NSError *));
static void (*orig_wsReceiveMessage)(id, SEL, void (^)(NSURLSessionWebSocketMessage *, NSError *));

// В ObjCTurboModule аргументы могут иметь типы NSString* / double, поэтому принимаем сырые регистры без ARC retain
static void (*orig_rctWsConnect)(__unsafe_unretained id, SEL, __unsafe_unretained id, __unsafe_unretained id, __unsafe_unretained id, double);
static void (*orig_rctWsSend)(__unsafe_unretained id, SEL, __unsafe_unretained id, double);

// MARK: - Логирование и перехват краша

static NSString *DocumentsFilePath(NSString *filename) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = [paths firstObject];
    return [docsDir stringByAppendingPathComponent:filename];
}

static void RebaseLog(NSString *format, ...) {
    static NSString *logPath = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        logPath = DocumentsFilePath(@"rebase_aifriend.log");
        [@"" writeToFile:logPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    });

    va_list args;
    va_start(args, format);
    NSString *msg = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);

    NSLog(@"[AIFriendPass] %@", msg);

    [gLock lock];
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], msg];
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
    if (fh) {
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    }
    [gLock unlock];
}

static void HandleUncaughtException(NSException *exception) {
    RebaseLog(@"=== UNCAUGHT OBJC EXCEPTION ===\nName: %@\nReason: %@\nCallStack:\n%@",
              exception.name, exception.reason, exception.callStackSymbols);
}

static void HandleCrashSignal(int sig) {
    void *callstack[64];
    int frames = backtrace(callstack, 64);
    char **strs = backtrace_symbols(callstack, frames);
    NSMutableString *trace = [NSMutableString stringWithFormat:@"=== FATAL SIGNAL %d ===\n", sig];
    for (int i = 0; i < frames; i++) {
        [trace appendFormat:@"%s\n", strs[i]];
    }
    free(strs);

    NSString *logPath = DocumentsFilePath(@"rebase_aifriend.log");
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
    if (fh) {
        [fh seekToEndOfFile];
        [fh writeData:[trace dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    }

    signal(sig, SIG_DFL);
    raise(sig);
}

static NSString *SafeUTF8String(NSData *data, NSUInteger maxLen) {
    if (!data || data.length == 0) return @"<empty>";
    NSData *slice = data.length > maxLen ? [data subdataWithRange:NSMakeRange(0, maxLen)] : data;
    NSString *str = [[NSString alloc] initWithData:slice encoding:NSUTF8StringEncoding];
    if (!str) {
        return [NSString stringWithFormat:@"<binary %lu bytes>", (unsigned long)data.length];
    }
    if (data.length > maxLen) {
        return [str stringByAppendingFormat:@"... <truncated, total %lu bytes>", (unsigned long)data.length];
    }
    return str;
}

static void LogHTTPExchange(NSString *tag, NSURLRequest *request, NSURLResponse *response, NSData *rawData, NSData *patchedData, NSError *error) {
    NSString *urlStr = request.URL.absoluteString ?: response.URL.absoluteString ?: @"<no-url>";
    NSString *method = request.HTTPMethod ?: @"GET";
    NSDictionary *headers = request.allHTTPHeaderFields ?: @{};
    NSData *bodyData = request.HTTPBody;

    NSInteger status = 0;
    if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
        status = [(NSHTTPURLResponse *)response statusCode];
    }

    NSString *respBody = SafeUTF8String(rawData, 4096);
    BOOL wasPatched = (patchedData && rawData && ![patchedData isEqualToData:rawData]);

    NSMutableString *dump = [NSMutableString string];
    [dump appendFormat:@"\n--- [%@] %@ %@ (HTTP %ld) ---\n", tag, method, urlStr, (long)status];
    [dump appendFormat:@"REQ HEADERS: %@\n", headers];
    if (bodyData.length > 0) {
        [dump appendFormat:@"REQ BODY: %@\n", SafeUTF8String(bodyData, 4096)];
    }
    if (error) {
        [dump appendFormat:@"ERROR: %@\n", error.localizedDescription];
    }
    [dump appendFormat:@"RESP BODY (RAW): %@\n", respBody];
    if (wasPatched) {
        [dump appendFormat:@"RESP BODY (PATCHED): %@\n", SafeUTF8String(patchedData, 4096)];
    }
    [dump appendString:@"----------------------------------------"];

    RebaseLog(@"%@", dump);
}

// MARK: - Фильтрация URL

static BOOL ShouldSkipURL(NSString *urlStr) {
    if (!urlStr || urlStr.length == 0) return YES;
    NSString *lower = [urlStr lowercaseString];

    NSArray<NSString *> *skipList = @[
        @"google-analytics",
        @"crashlytics",
        @"app-measurement.com",
        @"firebaselogging",
        @"sentry.io",
        @"/api/legal-documents",
        @".png",
        @".jpg",
        @".jpeg",
        @".webp",
        @".mp3",
        @".wav"
    ];

    for (NSString *pattern in skipList) {
        if ([lower containsString:pattern]) {
            return YES;
        }
    }
    return NO;
}

static BOOL ShouldPatchURL(NSString *urlStr) {
    if (!urlStr) return NO;
    NSString *lower = [urlStr lowercaseString];
    if (![lower containsString:@"ai-friend.io"]) return NO;

    return ([lower containsString:@"/api/check-auth"] ||
            [lower containsString:@"subscriptions/status"] ||
            [lower containsString:@"subscriptions/entitlements"] ||
            [lower hasSuffix:@"/api/profile"] ||
            [lower containsString:@"/api/profile?"]);
}

// MARK: - Точечный патч JSON для AI Friend

static NSData *PatchHTTPResponseIfNeeded(NSData *data, NSURLResponse *response, NSURLRequest *request) {
    NSString *urlStr = request.URL.absoluteString ?: response.URL.absoluteString;
    if (ShouldSkipURL(urlStr) || !ShouldPatchURL(urlStr)) return data;
    if (!data || data.length == 0) return data;

    NSError *jsonErr = nil;
    id jsonObj = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:&jsonErr];
    if (jsonErr || ![jsonObj isKindOfClass:[NSMutableDictionary class]]) return data;

    NSMutableDictionary *dict = (NSMutableDictionary *)jsonObj;
    NSString *lower = [urlStr lowercaseString];

    if ([lower containsString:@"/api/check-auth"]) {
        dict[@"role"] = @"admin";
        dict[@"tester_expires_on"] = @"2099-12-31T23:59:59.000000";
    }

    if ([lower containsString:@"/api/profile"]) {
        dict[@"role"] = @"admin";
        dict[@"is_active"] = @YES;
        dict[@"chars_remaining"] = @999999;
        dict[@"char_limit"] = @999999;
        dict[@"extra_tokens"] = @999999;

        if ([dict[@"subscription"] isKindOfClass:[NSMutableDictionary class]]) {
            NSMutableDictionary *sub = dict[@"subscription"];
            sub[@"active"] = @YES;
            sub[@"status"] = @"active";
            sub[@"provider"] = @"app_store";
            sub[@"started_at"] = @"2024-01-01T00:00:00.000000";
            sub[@"ends_at"] = @"2099-12-31T23:59:59.000000";
            sub[@"days_left"] = @9999;
        }
        if ([dict[@"token_usage"] isKindOfClass:[NSMutableDictionary class]]) {
            dict[@"token_usage"][@"limit_tokens"] = @999999;
        }
    }

    if ([lower containsString:@"subscriptions/"]) {
        dict[@"active"] = @YES;
        dict[@"is_active"] = @YES;
        dict[@"has_active_subscription"] = @YES;
        dict[@"hasActiveSubscription"] = @YES;
        dict[@"status"] = @"active";
        dict[@"ends_at"] = @"2099-12-31T23:59:59.000000";
        dict[@"expires_at"] = @"2099-12-31T23:59:59.000000";
        dict[@"days_left"] = @9999;
    }

    NSData *outData = [NSJSONSerialization dataWithJSONObject:dict options:0 error:nil];
    return outData ?: data;
}

// MARK: - Хуки NSURLSession (HTTP Block + Delegate)

static NSString *TaskBufferKey(NSURLSession *session, NSURLSessionTask *task) {
    return [NSString stringWithFormat:@"%p_%lu", session, (unsigned long)task.taskIdentifier];
}

static id hook_dataTaskWithRequest(id self, SEL _cmd, NSURLRequest *request, void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
    NSString *urlStr = request.URL.absoluteString;
    if (ShouldSkipURL(urlStr) || !completionHandler) {
        return orig_dataTaskWithRequest(self, _cmd, request, completionHandler);
    }

    void (^wrappedHandler)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
        NSData *patched = PatchHTTPResponseIfNeeded(data, response, request);
        LogHTTPExchange(@"HTTP-BLOCK", request, response, data, patched, error);
        completionHandler(patched, response, error);
    };

    return orig_dataTaskWithRequest(self, _cmd, request, wrappedHandler);
}

static id hook_dataTaskWithRequestNoBlock(id self, SEL _cmd, NSURLRequest *request) {
    return orig_dataTaskWithRequestNoBlock(self, _cmd, request);
}

static id hook_uploadTaskWithRequestFromData(id self, SEL _cmd, NSURLRequest *request, NSData *bodyData) {
    NSString *urlStr = request.URL.absoluteString;
    if (!ShouldSkipURL(urlStr) && bodyData.length > 0) {
        RebaseLog(@"[UPLOAD-REQ-BODY] %@ %@ -> %@", request.HTTPMethod ?: @"POST", urlStr, SafeUTF8String(bodyData, 4096));
    }
    return orig_uploadTaskWithRequestFromData(self, _cmd, request, bodyData);
}

static void hook_didReceiveData(id self, SEL _cmd, NSURLSession *session, NSURLSessionDataTask *dataTask, NSData *data) {
    NSString *clsName = NSStringFromClass([self class]);
    NSString *key = TaskBufferKey(session, dataTask);

    [gLock lock];
    NSMutableData *buf = gTaskBuffers[key];
    if (!buf) {
        buf = [NSMutableData data];
        gTaskBuffers[key] = buf;
    }
    [buf appendData:data];
    IMP origIMP = [gOrigDidReceiveMap[clsName] pointerValue];
    [gLock unlock];

    NSString *urlStr = dataTask.currentRequest.URL.absoluteString ?: dataTask.originalRequest.URL.absoluteString;
    BOOL shouldBufferOnly = ShouldPatchURL(urlStr);

    if (!shouldBufferOnly && origIMP) {
        ((void (*)(id, SEL, NSURLSession *, NSURLSessionDataTask *, NSData *))origIMP)(self, _cmd, session, dataTask, data);
    }
}

static void hook_didComplete(id self, SEL _cmd, NSURLSession *session, NSURLSessionTask *task, NSError *error) {
    NSString *clsName = NSStringFromClass([self class]);
    NSString *key = TaskBufferKey(session, task);

    [gLock lock];
    NSData *rawData = [gTaskBuffers[key] copy];
    [gTaskBuffers removeObjectForKey:key];
    IMP origReceiveIMP = [gOrigDidReceiveMap[clsName] pointerValue];
    IMP origCompleteIMP = [gOrigDidCompleteMap[clsName] pointerValue];
    [gLock unlock];

    NSURLRequest *req = task.currentRequest ?: task.originalRequest;
    NSString *urlStr = req.URL.absoluteString;

    if (!ShouldSkipURL(urlStr)) {
        NSData *patched = PatchHTTPResponseIfNeeded(rawData, task.response, req);
        LogHTTPExchange(@"HTTP-DELEGATE", req, task.response, rawData, patched, error);

        if (ShouldPatchURL(urlStr) && origReceiveIMP && patched.length > 0) {
            ((void (*)(id, SEL, NSURLSession *, NSURLSessionDataTask *, NSData *))origReceiveIMP)(
                self, @selector(URLSession:dataTask:didReceiveData:), session, (NSURLSessionDataTask *)task, patched
            );
        }
    }

    if (origCompleteIMP) {
        ((void (*)(id, SEL, NSURLSession *, NSURLSessionTask *, NSError *))origCompleteIMP)(self, _cmd, session, task, error);
    }
}

static void SwizzleSessionDelegateIfNeeded(id delegate) {
    if (!delegate) return;
    Class cls = object_getClass(delegate);
    NSString *clsName = NSStringFromClass(cls);

    [gLock lock];
    if ([gSwizzledDelegateClasses containsObject:clsName]) {
        [gLock unlock];
        return;
    }
    [gSwizzledDelegateClasses addObject:clsName];

    SEL selReceive = @selector(URLSession:dataTask:didReceiveData:);
    Method mReceive = class_getInstanceMethod(cls, selReceive);
    if (mReceive) {
        IMP orig = method_getImplementation(mReceive);
        gOrigDidReceiveMap[clsName] = [NSValue valueWithPointer:orig];
        method_setImplementation(mReceive, (IMP)hook_didReceiveData);
    }

    SEL selComplete = @selector(URLSession:task:didCompleteWithError:);
    Method mComplete = class_getInstanceMethod(cls, selComplete);
    if (mComplete) {
        IMP orig = method_getImplementation(mComplete);
        gOrigDidCompleteMap[clsName] = [NSValue valueWithPointer:orig];
        method_setImplementation(mComplete, (IMP)hook_didComplete);
    }
    [gLock unlock];
}

static id hook_sessionWithConfig(id self, SEL _cmd, NSURLSessionConfiguration *config, id delegate, NSOperationQueue *queue) {
    SwizzleSessionDelegateIfNeeded(delegate);
    return orig_sessionWithConfig(self, _cmd, config, delegate, queue);
}

// MARK: - Хуки WebSocket

static NSString *FormatWSMessage(NSURLSessionWebSocketMessage *message) {
    if (!message) return @"<nil>";
    if (message.type == NSURLSessionWebSocketMessageTypeString) {
        return message.string ?: @"<empty-string>";
    }
    return SafeUTF8String(message.data, 4096);
}

static id hook_wsTaskWithURL(id self, SEL _cmd, NSURL *url) {
    RebaseLog(@"[WS-CONNECT-URL] %@", url.absoluteString);
    return orig_wsTaskWithURL(self, _cmd, url);
}

static id hook_wsTaskWithRequest(id self, SEL _cmd, NSURLRequest *request) {
    RebaseLog(@"[WS-CONNECT-REQ] %@ | HEADERS: %@", request.URL.absoluteString, request.allHTTPHeaderFields);
    return orig_wsTaskWithRequest(self, _cmd, request);
}

static void hook_wsSendMessage(id self, SEL _cmd, NSURLSessionWebSocketMessage *message, void (^completionHandler)(NSError *)) {
    RebaseLog(@"[WS-SEND] %@", FormatWSMessage(message));
    orig_wsSendMessage(self, _cmd, message, completionHandler);
}

static void hook_wsReceiveMessage(id self, SEL _cmd, void (^completionHandler)(NSURLSessionWebSocketMessage *, NSError *)) {
    if (!completionHandler) {
        orig_wsReceiveMessage(self, _cmd, completionHandler);
        return;
    }
    void (^wrapped)(NSURLSessionWebSocketMessage *, NSError *) = ^(NSURLSessionWebSocketMessage *message, NSError *error) {
        if (error) {
            RebaseLog(@"[WS-RECV-ERR] %@", error.localizedDescription);
        } else {
            RebaseLog(@"[WS-RECV] %@", FormatWSMessage(message));
        }
        completionHandler(message, error);
    };
    orig_wsReceiveMessage(self, _cmd, wrapped);
}

static void hook_rctWsConnect(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id urlArg, __unsafe_unretained id protocols, __unsafe_unretained id options, double socketID) {
    NSString *urlDesc = @"<unknown>";
    if ([urlArg isKindOfClass:[NSString class]]) {
        urlDesc = (NSString *)urlArg;
    } else if ([urlArg isKindOfClass:[NSURL class]]) {
        urlDesc = [(NSURL *)urlArg absoluteString] ?: @"<nil-url>";
    }
    RebaseLog(@"[RCT-WS-CONNECT id=%.0f] URL=%@ | protocols=%@ | options=%@", socketID, urlDesc, protocols, options);
    orig_rctWsConnect(self, _cmd, urlArg, protocols, options, socketID);
}

static void hook_rctWsSend(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id message, double socketID) {
    NSString *msgDesc = [message isKindOfClass:[NSString class]] ? (NSString *)message : @"<non-string>";
    RebaseLog(@"[RCT-WS-SEND id=%.0f] %@", socketID, msgDesc);
    orig_rctWsSend(self, _cmd, message, socketID);
}

// MARK: - Точка входа

__attribute__((constructor))
static void InitClawdAIPass(void) {
    gLock = [[NSLock alloc] init];
    gOrigDidReceiveMap = [NSMutableDictionary dictionary];
    gOrigDidCompleteMap = [NSMutableDictionary dictionary];
    gTaskBuffers = [NSMutableDictionary dictionary];
    gSwizzledDelegateClasses = [NSMutableSet set];

    NSSetUncaughtExceptionHandler(&HandleUncaughtException);
    signal(SIGABRT, HandleCrashSignal);
    signal(SIGSEGV, HandleCrashSignal);
    signal(SIGBUS, HandleCrashSignal);

    RebaseLog(@"=== ClawdAI_Bypass v3 (Safe TurboModule WS Signature) загружен ===");

    Class sessionCls = objc_getClass("NSURLSession");

    Method mDataTask = class_getInstanceMethod(sessionCls, @selector(dataTaskWithRequest:completionHandler:));
    if (mDataTask) {
        orig_dataTaskWithRequest = (void *)method_getImplementation(mDataTask);
        method_setImplementation(mDataTask, (IMP)hook_dataTaskWithRequest);
    }

    Method mDataTaskNoBlock = class_getInstanceMethod(sessionCls, @selector(dataTaskWithRequest:));
    if (mDataTaskNoBlock) {
        orig_dataTaskWithRequestNoBlock = (void *)method_getImplementation(mDataTaskNoBlock);
        method_setImplementation(mDataTaskNoBlock, (IMP)hook_dataTaskWithRequestNoBlock);
    }

    Method mUploadTask = class_getInstanceMethod(sessionCls, @selector(uploadTaskWithRequest:fromData:));
    if (mUploadTask) {
        orig_uploadTaskWithRequestFromData = (void *)method_getImplementation(mUploadTask);
        method_setImplementation(mUploadTask, (IMP)hook_uploadTaskWithRequestFromData);
    }

    Method mSessionCfg = class_getClassMethod(sessionCls, @selector(sessionWithConfiguration:delegate:delegateQueue:));
    if (mSessionCfg) {
        orig_sessionWithConfig = (void *)method_getImplementation(mSessionCfg);
        method_setImplementation(mSessionCfg, (IMP)hook_sessionWithConfig);
    }

    Method mWsURL = class_getInstanceMethod(sessionCls, @selector(webSocketTaskWithURL:));
    if (mWsURL) {
        orig_wsTaskWithURL = (void *)method_getImplementation(mWsURL);
        method_setImplementation(mWsURL, (IMP)hook_wsTaskWithURL);
    }

    Method mWsReq = class_getInstanceMethod(sessionCls, @selector(webSocketTaskWithRequest:));
    if (mWsReq) {
        orig_wsTaskWithRequest = (void *)method_getImplementation(mWsReq);
        method_setImplementation(mWsReq, (IMP)hook_wsTaskWithRequest);
    }

    Class wsTaskCls = objc_getClass("NSURLSessionWebSocketTask");
    if (wsTaskCls) {
        Method mSend = class_getInstanceMethod(wsTaskCls, @selector(sendMessage:completionHandler:));
        if (mSend) {
            orig_wsSendMessage = (void *)method_getImplementation(mSend);
            method_setImplementation(mSend, (IMP)hook_wsSendMessage);
        }

        Method mRecv = class_getInstanceMethod(wsTaskCls, @selector(receiveMessageWithCompletionHandler:));
        if (mRecv) {
            orig_wsReceiveMessage = (void *)method_getImplementation(mRecv);
            method_setImplementation(mRecv, (IMP)hook_wsReceiveMessage);
        }
    }

    Class rctWsCls = objc_getClass("RCTWebSocketModule");
    if (rctWsCls) {
        Method mRctConnect = class_getInstanceMethod(rctWsCls, @selector(connect:protocols:options:socketID:));
        if (mRctConnect) {
            orig_rctWsConnect = (void *)method_getImplementation(mRctConnect);
            method_setImplementation(mRctConnect, (IMP)hook_rctWsConnect);
        }

        Method mRctSend = class_getInstanceMethod(rctWsCls, @selector(send:forSocketID:));
        if (mRctSend) {
            orig_rctWsSend = (void *)method_getImplementation(mRctSend);
            method_setImplementation(mRctSend, (IMP)hook_rctWsSend);
        }
    }
}
