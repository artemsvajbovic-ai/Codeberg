#import <Foundation/Foundation.h>
#import <StoreKit/StoreKit.h>
#import <objc/runtime.h>
#include <execinfo.h>
#include <signal.h>

static NSMutableDictionary<NSString *, NSValue *> *gOrigDidReceiveMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDidCompleteMap = nil;
static NSMutableDictionary<NSString *, NSMutableData *> *gTaskBuffers = nil;
static NSMutableSet<NSString *> *gSwizzledDelegateClasses = nil;
static NSMutableSet<NSString *> *gSwizzledSKClasses = nil;
static NSMutableSet<NSString *> *gSwizzledSRDelegateClasses = nil;
static NSLock *gLock = nil;

static id (*orig_dataTaskWithRequest)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *));
static id (*orig_dataTaskWithRequestNoBlock)(id, SEL, NSURLRequest *);
static id (*orig_uploadTaskWithRequestFromData)(id, SEL, NSURLRequest *, NSData *);
static id (*orig_sessionWithConfig)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *);

// Хуки SocketRocket (SRWebSocket)
static id (*orig_srInitWithURLRequest)(id, SEL, NSURLRequest *, NSArray *, BOOL);
static id (*orig_srInitWithURLRequestSimple)(id, SEL, NSURLRequest *);
static void (*orig_srSetDelegate)(id, SEL, id);
static void (*orig_srOpen)(id, SEL);
static BOOL (*orig_srSendString)(id, SEL, NSString *, NSError **);
static BOOL (*orig_srSendData)(id, SEL, NSData *, NSError **);
static void (*orig_srSend)(id, SEL, id);
static void (*orig_srHandleMessage)(id, SEL, id);
static void (*orig_srCloseWithCode)(id, SEL, NSInteger, NSString *);

static NSMutableDictionary<NSString *, NSValue *> *gOrigSRDidOpenMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigSRDidFailMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigSRDidCloseMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigSRDidRecvMap = nil;

// Хуки NSURLSessionWebSocketTask (системный WebSocket iOS 13+)
static void (*orig_nswsSendMessage)(id, SEL, NSURLSessionWebSocketMessage *, void (^)(NSError *));
static void (*orig_nswsRecvMessage)(id, SEL, void (^)(NSURLSessionWebSocketMessage *, NSError *));
static void (*orig_nswsCancel)(id, SEL, NSURLSessionWebSocketCloseCode, NSData *);

// Хуки StoreKit
static id (*orig_skProductsInitWithIds)(id, SEL, NSSet<NSString *> *);
static void (*orig_skProductsStart)(id, SEL);
static void (*orig_skQueueAddPayment)(id, SEL, SKPayment *);
static void (*orig_skQueueRestore)(id, SEL);
static void (*orig_skQueueRestoreWithToken)(id, SEL, NSString *);
static void (*orig_skQueueFinishTx)(id, SEL, SKPaymentTransaction *);
static void (*orig_skQueueAddObserver)(id, SEL, id<SKPaymentTransactionObserver>);

static NSMutableDictionary<NSString *, NSValue *> *gOrigSKProductsRespMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigSKRequestFailMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigSKUpdatedTxMap = nil;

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

// MARK: - Хуки NSURLSession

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

// MARK: - Хуки NSURLSessionWebSocketTask (iOS 13+ / React Native)

static NSString *FormatNSURLWSMessage(NSURLSessionWebSocketMessage *msg) {
    if (!msg) return @"<nil>";
    if (msg.type == NSURLSessionWebSocketMessageTypeString) {
        return [NSString stringWithFormat:@"[TEXT] %@", msg.string];
    } else {
        return [NSString stringWithFormat:@"[BIN %luB] %@", (unsigned long)msg.data.length, SafeUTF8String(msg.data, 2048)];
    }
}

static void hook_nswsSendMessage(id self, SEL _cmd, NSURLSessionWebSocketMessage *message, void (^completionHandler)(NSError *error)) {
    RebaseLog(@"[NS-WS-SEND] %@", FormatNSURLWSMessage(message));
    void (^wrapped)(NSError *) = ^(NSError *error) {
        if (error) {
            RebaseLog(@"[NS-WS-SEND-ERR] %@", error.localizedDescription);
        }
        if (completionHandler) completionHandler(error);
    };
    orig_nswsSendMessage(self, _cmd, message, wrapped);
}

static void hook_nswsRecvMessage(id self, SEL _cmd, void (^completionHandler)(NSURLSessionWebSocketMessage *message, NSError *error)) {
    void (^wrapped)(NSURLSessionWebSocketMessage *, NSError *) = ^(NSURLSessionWebSocketMessage *message, NSError *error) {
        if (message) {
            RebaseLog(@"[NS-WS-RECV] %@", FormatNSURLWSMessage(message));
        }
        if (error) {
            RebaseLog(@"[NS-WS-RECV-ERR] code=%ld %@", (long)error.code, error.localizedDescription);
        }
        if (completionHandler) completionHandler(message, error);
    };
    orig_nswsRecvMessage(self, _cmd, wrapped);
}

static void hook_nswsCancel(id self, SEL _cmd, NSURLSessionWebSocketCloseCode closeCode, NSData *reason) {
    RebaseLog(@"[NS-WS-CLOSE] code=%ld reason=%@", (long)closeCode, SafeUTF8String(reason, 1024));
    orig_nswsCancel(self, _cmd, closeCode, reason);
}

// MARK: - Хуки SocketRocket (SRWebSocket + Delegate)

static NSString *FormatSRPayload(id payload) {
    if (!payload) return @"<nil>";
    if ([payload isKindOfClass:[NSString class]]) {
        return (NSString *)payload;
    }
    if ([payload isKindOfClass:[NSData class]]) {
        return SafeUTF8String((NSData *)payload, 4096);
    }
    return [NSString stringWithFormat:@"<class %@>", NSStringFromClass([payload class])];
}

static void hook_srDidOpen(id self, SEL _cmd, id ws) {
    RebaseLog(@"[SR-WS-CONNECTED] ws=%p", ws);
    NSString *clsName = NSStringFromClass([self class]);
    [gLock lock];
    IMP origIMP = [gOrigSRDidOpenMap[clsName] pointerValue];
    [gLock unlock];
    if (origIMP) {
        ((void (*)(id, SEL, id))origIMP)(self, _cmd, ws);
    }
}

static void hook_srDidFailWithError(id self, SEL _cmd, id ws, NSError *error) {
    RebaseLog(@"[SR-WS-FAIL] domain=%@ code=%ld desc=%@", error.domain, (long)error.code, error.localizedDescription);
    NSString *clsName = NSStringFromClass([self class]);
    [gLock lock];
    IMP origIMP = [gOrigSRDidFailMap[clsName] pointerValue];
    [gLock unlock];
    if (origIMP) {
        ((void (*)(id, SEL, id, NSError *))origIMP)(self, _cmd, ws, error);
    }
}

static void hook_srDidCloseWithCode(id self, SEL _cmd, id ws, NSInteger code, NSString *reason, BOOL wasClean) {
    RebaseLog(@"[SR-WS-CLOSE] code=%ld reason=%@ clean=%d", (long)code, reason ?: @"<nil>", wasClean);
    NSString *clsName = NSStringFromClass([self class]);
    [gLock lock];
    IMP origIMP = [gOrigSRDidCloseMap[clsName] pointerValue];
    [gLock unlock];
    if (origIMP) {
        ((void (*)(id, SEL, id, NSInteger, NSString *, BOOL))origIMP)(self, _cmd, ws, code, reason, wasClean);
    }
}

static void hook_srDidReceiveMessage(id self, SEL _cmd, id ws, id message) {
    RebaseLog(@"[SR-WS-RECV-DEL] %@", FormatSRPayload(message));
    NSString *clsName = NSStringFromClass([self class]);
    [gLock lock];
    IMP origIMP = [gOrigSRDidRecvMap[clsName] pointerValue];
    [gLock unlock];
    if (origIMP) {
        ((void (*)(id, SEL, id, id))origIMP)(self, _cmd, ws, message);
    }
}

static void SwizzleSRDelegateIfNeeded(id delegate) {
    if (!delegate) return;
    Class cls = object_getClass(delegate);
    NSString *clsName = NSStringFromClass(cls);

    [gLock lock];
    if ([gSwizzledSRDelegateClasses containsObject:clsName]) {
        [gLock unlock];
        return;
    }
    [gSwizzledSRDelegateClasses addObject:clsName];

    SEL selOpen = NSSelectorFromString(@"webSocketDidOpen:");
    Method mOpen = class_getInstanceMethod(cls, selOpen);
    if (mOpen) {
        gOrigSRDidOpenMap[clsName] = [NSValue valueWithPointer:method_getImplementation(mOpen)];
        method_setImplementation(mOpen, (IMP)hook_srDidOpen);
    }

    SEL selFail = NSSelectorFromString(@"webSocket:didFailWithError:");
    Method mFail = class_getInstanceMethod(cls, selFail);
    if (mFail) {
        gOrigSRDidFailMap[clsName] = [NSValue valueWithPointer:method_getImplementation(mFail)];
        method_setImplementation(mFail, (IMP)hook_srDidFailWithError);
    }

    SEL selClose = NSSelectorFromString(@"webSocket:didCloseWithCode:reason:wasClean:");
    Method mClose = class_getInstanceMethod(cls, selClose);
    if (mClose) {
        gOrigSRDidCloseMap[clsName] = [NSValue valueWithPointer:method_getImplementation(mClose)];
        method_setImplementation(mClose, (IMP)hook_srDidCloseWithCode);
    }

    SEL selRecv = NSSelectorFromString(@"webSocket:didReceiveMessage:");
    Method mRecv = class_getInstanceMethod(cls, selRecv);
    if (mRecv) {
        gOrigSRDidRecvMap[clsName] = [NSValue valueWithPointer:method_getImplementation(mRecv)];
        method_setImplementation(mRecv, (IMP)hook_srDidReceiveMessage);
    }
    [gLock unlock];
}

static id hook_srInitWithURLRequest(id self, SEL _cmd, NSURLRequest *request, NSArray *protocols, BOOL allowsUntrustedSSLCertificates) {
    RebaseLog(@"[SR-WS-OPEN] %@ | HEADERS: %@", request.URL.absoluteString, request.allHTTPHeaderFields);
    return orig_srInitWithURLRequest(self, _cmd, request, protocols, allowsUntrustedSSLCertificates);
}

static id hook_srInitWithURLRequestSimple(id self, SEL _cmd, NSURLRequest *request) {
    RebaseLog(@"[SR-WS-OPEN-SIMPLE] %@ | HEADERS: %@", request.URL.absoluteString, request.allHTTPHeaderFields);
    return orig_srInitWithURLRequestSimple(self, _cmd, request);
}

static void hook_srSetDelegate(id self, SEL _cmd, id delegate) {
    SwizzleSRDelegateIfNeeded(delegate);
    orig_srSetDelegate(self, _cmd, delegate);
}

static void hook_srOpen(id self, SEL _cmd) {
    // На случай если delegate был выставлен через KVC или свойство до open
    SEL delSel = @selector(delegate);
    if ([self respondsToSelector:delSel]) {
        id del = ((id (*)(id, SEL))objc_msgSend)(self, delSel);
        SwizzleSRDelegateIfNeeded(del);
    }
    orig_srOpen(self, _cmd);
}

static BOOL hook_srSendString(id self, SEL _cmd, NSString *string, NSError **error) {
    RebaseLog(@"[SR-WS-SEND-STR] %@", string);
    return orig_srSendString(self, _cmd, string, error);
}

static BOOL hook_srSendData(id self, SEL _cmd, NSData *data, NSError **error) {
    RebaseLog(@"[SR-WS-SEND-DATA] %@", SafeUTF8String(data, 4096));
    return orig_srSendData(self, _cmd, data, error);
}

static void hook_srSend(id self, SEL _cmd, id data) {
    RebaseLog(@"[SR-WS-SEND] %@", FormatSRPayload(data));
    orig_srSend(self, _cmd, data);
}

static void hook_srHandleMessage(id self, SEL _cmd, id message) {
    RebaseLog(@"[SR-WS-RECV] %@", FormatSRPayload(message));
    orig_srHandleMessage(self, _cmd, message);
}

static void hook_srCloseWithCode(id self, SEL _cmd, NSInteger code, NSString *reason) {
    RebaseLog(@"[SR-WS-CLIENT-CLOSE] code=%ld reason=%@", (long)code, reason ?: @"<nil>");
    orig_srCloseWithCode(self, _cmd, code, reason);
}

// MARK: - Хуки StoreKit (IAP Sniffer)

static void hook_skProductsDidReceiveResponse(id self, SEL _cmd, SKProductsRequest *request, SKProductsResponse *response) {
    NSMutableArray<NSString *> *valid = [NSMutableArray array];
    for (SKProduct *p in response.products) {
        [valid addObject:[NSString stringWithFormat:@"%@ (%@ %@)", p.productIdentifier, p.price, p.priceLocale.currencyCode]];
    }
    RebaseLog(@"[SK-PRODUCTS-RESP] valid=%@ | invalid=%@", valid, response.invalidProductIdentifiers);

    NSString *clsName = NSStringFromClass([self class]);
    [gLock lock];
    IMP origIMP = [gOrigSKProductsRespMap[clsName] pointerValue];
    [gLock unlock];
    if (origIMP) {
        ((void (*)(id, SEL, SKProductsRequest *, SKProductsResponse *))origIMP)(self, _cmd, request, response);
    }
}

static void hook_skRequestDidFailWithError(id self, SEL _cmd, SKRequest *request, NSError *error) {
    RebaseLog(@"[SK-REQUEST-FAIL] req=%@ | domain=%@ code=%ld desc=%@",
              NSStringFromClass([request class]), error.domain, (long)error.code, error.localizedDescription);

    NSString *clsName = NSStringFromClass([self class]);
    [gLock lock];
    IMP origIMP = [gOrigSKRequestFailMap[clsName] pointerValue];
    [gLock unlock];
    if (origIMP) {
        ((void (*)(id, SEL, SKRequest *, NSError *))origIMP)(self, _cmd, request, error);
    }
}

static void hook_skUpdatedTransactions(id self, SEL _cmd, SKPaymentQueue *queue, NSArray<SKPaymentTransaction *> *transactions) {
    for (SKPaymentTransaction *tx in transactions) {
        RebaseLog(@"[SK-TX-UPDATE] productId=%@ | state=%ld | txId=%@ | err=%@ (domain=%@ code=%ld)",
                  tx.payment.productIdentifier,
                  (long)tx.transactionState,
                  tx.transactionIdentifier,
                  tx.error.localizedDescription,
                  tx.error.domain,
                  (long)tx.error.code);
    }

    NSString *clsName = NSStringFromClass([self class]);
    [gLock lock];
    IMP origIMP = [gOrigSKUpdatedTxMap[clsName] pointerValue];
    [gLock unlock];
    if (origIMP) {
        ((void (*)(id, SEL, SKPaymentQueue *, NSArray<SKPaymentTransaction *> *))origIMP)(self, _cmd, queue, transactions);
    }
}

static void SwizzleStoreKitObjectIfNeeded(id obj) {
    if (!obj) return;
    Class cls = object_getClass(obj);
    NSString *clsName = NSStringFromClass(cls);

    [gLock lock];
    if ([gSwizzledSKClasses containsObject:clsName]) {
        [gLock unlock];
        return;
    }
    [gSwizzledSKClasses addObject:clsName];

    SEL selResp = @selector(productsRequest:didReceiveResponse:);
    Method mResp = class_getInstanceMethod(cls, selResp);
    if (mResp) {
        gOrigSKProductsRespMap[clsName] = [NSValue valueWithPointer:method_getImplementation(mResp)];
        method_setImplementation(mResp, (IMP)hook_skProductsDidReceiveResponse);
    }

    SEL selFail = @selector(request:didFailWithError:);
    Method mFail = class_getInstanceMethod(cls, selFail);
    if (mFail) {
        gOrigSKRequestFailMap[clsName] = [NSValue valueWithPointer:method_getImplementation(mFail)];
        method_setImplementation(mFail, (IMP)hook_skRequestDidFailWithError);
    }

    SEL selTx = @selector(paymentQueue:updatedTransactions:);
    Method mTx = class_getInstanceMethod(cls, selTx);
    if (mTx) {
        gOrigSKUpdatedTxMap[clsName] = [NSValue valueWithPointer:method_getImplementation(mTx)];
        method_setImplementation(mTx, (IMP)hook_skUpdatedTransactions);
    }
    [gLock unlock];
}

static id hook_skProductsInitWithIds(id self, SEL _cmd, NSSet<NSString *> *productIdentifiers) {
    RebaseLog(@"[SK-PRODUCTS-INIT] productIdentifiers=%@", productIdentifiers);
    return orig_skProductsInitWithIds(self, _cmd, productIdentifiers);
}

static void hook_skProductsStart(id self, SEL _cmd) {
    SKProductsRequest *req = (SKProductsRequest *)self;
    SwizzleStoreKitObjectIfNeeded(req.delegate);
    RebaseLog(@"[SK-PRODUCTS-START] delegate=%@", NSStringFromClass([req.delegate class]));
    orig_skProductsStart(self, _cmd);
}

static void hook_skQueueAddPayment(id self, SEL _cmd, SKPayment *payment) {
    RebaseLog(@"[SK-ADD-PAYMENT] productId=%@ | quantity=%ld | appAccountToken=%@ | simulatesAskToBuy=%d",
              payment.productIdentifier,
              (long)payment.quantity,
              payment.applicationUsername,
              payment.simulatesAskToBuyInSandbox);
    orig_skQueueAddPayment(self, _cmd, payment);
}

static void hook_skQueueRestore(id self, SEL _cmd) {
    RebaseLog(@"[SK-RESTORE-TRANSACTIONS]");
    orig_skQueueRestore(self, _cmd);
}

static void hook_skQueueRestoreWithToken(id self, SEL _cmd, NSString *username) {
    RebaseLog(@"[SK-RESTORE-TRANSACTIONS-USER] username=%@", username);
    orig_skQueueRestoreWithToken(self, _cmd, username);
}

static void hook_skQueueFinishTx(id self, SEL _cmd, SKPaymentTransaction *tx) {
    RebaseLog(@"[SK-FINISH-TX] productId=%@ | txId=%@ | state=%ld",
              tx.payment.productIdentifier, tx.transactionIdentifier, (long)tx.transactionState);
    orig_skQueueFinishTx(self, _cmd, tx);
}

static void hook_skQueueAddObserver(id self, SEL _cmd, id<SKPaymentTransactionObserver> observer) {
    RebaseLog(@"[SK-ADD-OBSERVER] observer=%@", NSStringFromClass([observer class]));
    SwizzleStoreKitObjectIfNeeded(observer);
    orig_skQueueAddObserver(self, _cmd, observer);
}

// MARK: - Точка входа

__attribute__((constructor))
static void InitClawdAIPass(void) {
    gLock = [[NSLock alloc] init];
    gOrigDidReceiveMap = [NSMutableDictionary dictionary];
    gOrigDidCompleteMap = [NSMutableDictionary dictionary];
    gTaskBuffers = [NSMutableDictionary dictionary];
    gSwizzledDelegateClasses = [NSMutableSet set];
    gSwizzledSKClasses = [NSMutableSet set];
    gSwizzledSRDelegateClasses = [NSMutableSet set];
    gOrigSRDidOpenMap = [NSMutableDictionary dictionary];
    gOrigSRDidFailMap = [NSMutableDictionary dictionary];
    gOrigSRDidCloseMap = [NSMutableDictionary dictionary];
    gOrigSRDidRecvMap = [NSMutableDictionary dictionary];
    gOrigSKProductsRespMap = [NSMutableDictionary dictionary];
    gOrigSKRequestFailMap = [NSMutableDictionary dictionary];
    gOrigSKUpdatedTxMap = [NSMutableDictionary dictionary];

    NSSetUncaughtExceptionHandler(&HandleUncaughtException);
    signal(SIGABRT, HandleCrashSignal);
    signal(SIGSEGV, HandleCrashSignal);
    signal(SIGBUS, HandleCrashSignal);

    RebaseLog(@"=== ClawdAI_Bypass v7 (HTTP + WS Full + StoreKit Sniffer) загружен ===");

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

    // Системный NSURLSessionWebSocketTask
    Class nsWsCls = objc_getClass("__NSURLSessionWebSocketTask");
    if (!nsWsCls) nsWsCls = objc_getClass("NSURLSessionWebSocketTask");
    if (nsWsCls) {
        Method mNsSend = class_getInstanceMethod(nsWsCls, @selector(sendMessage:completionHandler:));
        if (mNsSend) {
            orig_nswsSendMessage = (void *)method_getImplementation(mNsSend);
            method_setImplementation(mNsSend, (IMP)hook_nswsSendMessage);
        }

        Method mNsRecv = class_getInstanceMethod(nsWsCls, @selector(receiveMessageWithCompletionHandler:));
        if (mNsRecv) {
            orig_nswsRecvMessage = (void *)method_getImplementation(mNsRecv);
            method_setImplementation(mNsRecv, (IMP)hook_nswsRecvMessage);
        }

        Method mNsCancel = class_getInstanceMethod(nsWsCls, @selector(cancelWithCloseCode:reason:));
        if (mNsCancel) {
            orig_nswsCancel = (void *)method_getImplementation(mNsCancel);
            method_setImplementation(mNsCancel, (IMP)hook_nswsCancel);
        }
    }

    // SocketRocket
    Class srCls = objc_getClass("SRWebSocket");
    if (srCls) {
        Method mInitFull = class_getInstanceMethod(srCls, @selector(initWithURLRequest:protocols:allowsUntrustedSSLCertificates:));
        if (mInitFull) {
            orig_srInitWithURLRequest = (void *)method_getImplementation(mInitFull);
            method_setImplementation(mInitFull, (IMP)hook_srInitWithURLRequest);
        }

        Method mInitSimple = class_getInstanceMethod(srCls, @selector(initWithURLRequest:));
        if (mInitSimple) {
            orig_srInitWithURLRequestSimple = (void *)method_getImplementation(mInitSimple);
            method_setImplementation(mInitSimple, (IMP)hook_srInitWithURLRequestSimple);
        }

        Method mSetDel = class_getInstanceMethod(srCls, @selector(setDelegate:));
        if (mSetDel) {
            orig_srSetDelegate = (void *)method_getImplementation(mSetDel);
            method_setImplementation(mSetDel, (IMP)hook_srSetDelegate);
        }

        Method mOpen = class_getInstanceMethod(srCls, @selector(open));
        if (mOpen) {
            orig_srOpen = (void *)method_getImplementation(mOpen);
            method_setImplementation(mOpen, (IMP)hook_srOpen);
        }

        Method mSendStr = class_getInstanceMethod(srCls, @selector(sendString:error:));
        if (mSendStr) {
            orig_srSendString = (void *)method_getImplementation(mSendStr);
            method_setImplementation(mSendStr, (IMP)hook_srSendString);
        }

        Method mSendData = class_getInstanceMethod(srCls, @selector(sendData:error:));
        if (mSendData) {
            orig_srSendData = (void *)method_getImplementation(mSendData);
            method_setImplementation(mSendData, (IMP)hook_srSendData);
        }

        Method mSendLegacy = class_getInstanceMethod(srCls, @selector(send:));
        if (mSendLegacy) {
            orig_srSend = (void *)method_getImplementation(mSendLegacy);
            method_setImplementation(mSendLegacy, (IMP)hook_srSend);
        }

        Method mHandleMsg = class_getInstanceMethod(srCls, @selector(_handleMessage:));
        if (mHandleMsg) {
            orig_srHandleMessage = (void *)method_getImplementation(mHandleMsg);
            method_setImplementation(mHandleMsg, (IMP)hook_srHandleMessage);
        }

        Method mCloseCode = class_getInstanceMethod(srCls, @selector(closeWithCode:reason:));
        if (mCloseCode) {
            orig_srCloseWithCode = (void *)method_getImplementation(mCloseCode);
            method_setImplementation(mCloseCode, (IMP)hook_srCloseWithCode);
        }
    }

    // StoreKit хуки
    Class skProdReqCls = objc_getClass("SKProductsRequest");
    if (skProdReqCls) {
        Method mInitIds = class_getInstanceMethod(skProdReqCls, @selector(initWithProductIdentifiers:));
        if (mInitIds) {
            orig_skProductsInitWithIds = (void *)method_getImplementation(mInitIds);
            method_setImplementation(mInitIds, (IMP)hook_skProductsInitWithIds);
        }

        Method mStart = class_getInstanceMethod(skProdReqCls, @selector(start));
        if (mStart) {
            orig_skProductsStart = (void *)method_getImplementation(mStart);
            method_setImplementation(mStart, (IMP)hook_skProductsStart);
        }
    }

    Class skQueueCls = objc_getClass("SKPaymentQueue");
    if (skQueueCls) {
        Method mAddPay = class_getInstanceMethod(skQueueCls, @selector(addPayment:));
        if (mAddPay) {
            orig_skQueueAddPayment = (void *)method_getImplementation(mAddPay);
            method_setImplementation(mAddPay, (IMP)hook_skQueueAddPayment);
        }

        Method mRestore = class_getInstanceMethod(skQueueCls, @selector(restoreCompletedTransactions));
        if (mRestore) {
            orig_skQueueRestore = (void *)method_getImplementation(mRestore);
            method_setImplementation(mRestore, (IMP)hook_skQueueRestore);
        }

        Method mRestoreUser = class_getInstanceMethod(skQueueCls, @selector(restoreCompletedTransactionsWithApplicationUsername:));
        if (mRestoreUser) {
            orig_skQueueRestoreWithToken = (void *)method_getImplementation(mRestoreUser);
            method_setImplementation(mRestoreUser, (IMP)hook_skQueueRestoreWithToken);
        }

        Method mFinish = class_getInstanceMethod(skQueueCls, @selector(finishTransaction:));
        if (mFinish) {
            orig_skQueueFinishTx = (void *)method_getImplementation(mFinish);
            method_setImplementation(mFinish, (IMP)hook_skQueueFinishTx);
        }

        Method mObs = class_getInstanceMethod(skQueueCls, @selector(addTransactionObserver:));
        if (mObs) {
            orig_skQueueAddObserver = (void *)method_getImplementation(mObs);
            method_setImplementation(mObs, (IMP)hook_skQueueAddObserver);
        }
    }
}
