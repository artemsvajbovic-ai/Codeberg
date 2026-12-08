#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <objc/message.h>

// ============================================================================
// 1. Потокобезопасный логгер в Documents/traffic_dump.txt
// ============================================================================

static NSString *GetDumpFilePath(void) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return [paths.firstObject stringByAppendingPathComponent:@"traffic_dump.txt"];
}

static void AppendTrafficLog(NSString *block) {
    static dispatch_queue_t logQueue;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        logQueue = dispatch_queue_create("com.rebase.traffic.logger", DISPATCH_QUEUE_SERIAL);
    });

    dispatch_async(logQueue, ^{
        NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
        fmt.dateFormat = @"HH:mm:ss.SSS";
        NSString *ts = [fmt stringFromDate:[NSDate date]];

        NSString *formatted = [NSString stringWithFormat:@"[%@] %@\n========================================\n", ts, block];
        NSData *data = [formatted dataUsingEncoding:NSUTF8StringEncoding];
        if (!data) return;

        NSString *path = GetDumpFilePath();
        NSFileManager *fm = [NSFileManager defaultManager];
        if (![fm fileExistsAtPath:path]) {
            [data writeToFile:path atomically:YES];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
            if (fh) {
                @try {
                    [fh seekToEndOfFile];
                    [fh writeData:data];
                } @catch (NSException *e) {
                    (void)e;
                } @finally {
                    [fh closeFile];
                }
            }
        }
    });
}

static NSString *FormatBodyData(NSData *data) {
    if (!data || data.length == 0) return @"<empty>";
    NSString *utf8 = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (utf8) {
        return utf8;
    }
    NSUInteger previewLen = MIN(data.length, (NSUInteger)256);
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSMutableString *hex = [NSMutableString stringWithCapacity:previewLen * 2];
    for (NSUInteger i = 0; i < previewLen; i++) {
        [hex appendFormat:@"%02x", bytes[i]];
    }
    return [NSString stringWithFormat:@"<BINARY %lu bytes, hex[0..%lu]: %@>",
            (unsigned long)data.length, (unsigned long)previewLen, hex];
}

static void LogRequest(NSString *tag, NSURLRequest *request, NSData *explicitBody) {
    if (!request) return;
    NSData *body = explicitBody ?: request.HTTPBody;
    NSMutableString *out = [NSMutableString stringWithFormat:@">>> [%@] %@ %@\nHeaders: %@\n",
                            tag,
                            request.HTTPMethod ?: @"GET",
                            request.URL.absoluteString ?: @"<nil>",
                            request.allHTTPHeaderFields ?: @{}];
    if (body.length > 0) {
        [out appendFormat:@"Body:\n%@\n", FormatBodyData(body)];
    }
    AppendTrafficLog(out);
}

static void LogResponse(NSString *tag, NSURLResponse *response, NSData *data, NSError *error) {
    NSHTTPURLResponse *http = [response isKindOfClass:[NSHTTPURLResponse class]] ? (NSHTTPURLResponse *)response : nil;
    NSMutableString *out = [NSMutableString stringWithFormat:@"<<< [%@] STATUS %ld | %@\n",
                            tag,
                            (long)(http ? http.statusCode : 0),
                            response.URL.absoluteString ?: @"<nil>"];
    if (http.allHeaderFields) {
        [out appendFormat:@"Headers: %@\n", http.allHeaderFields];
    }
    if (data.length > 0) {
        [out appendFormat:@"Body:\n%@\n", FormatBodyData(data)];
    }
    if (error) {
        [out appendFormat:@"Error: %@ (code %ld)\n", error.localizedDescription, (long)error.code];
    }
    AppendTrafficLog(out);
}

// ============================================================================
// 2. Буфер для делегатских задач (когда completionHandler == nil)
// ============================================================================

static NSMutableDictionary<NSNumber *, NSMutableData *> *gTaskBuffers;
static dispatch_queue_t gBufferQueue;

static void BufferAppendData(NSURLSessionTask *task, NSData *chunk) {
    if (!task || !chunk.length) return;
    NSNumber *key = @(task.taskIdentifier);
    dispatch_sync(gBufferQueue, ^{
        NSMutableData *buf = gTaskBuffers[key];
        if (!buf) {
            buf = [NSMutableData data];
            gTaskBuffers[key] = buf;
        }
        [buf appendData:chunk];
    });
}

static NSData *BufferPopData(NSURLSessionTask *task) {
    if (!task) return nil;
    NSNumber *key = @(task.taskIdentifier);
    __block NSData *result = nil;
    dispatch_sync(gBufferQueue, ^{
        result = [gTaskBuffers[key] copy];
        [gTaskBuffers removeObjectForKey:key];
    });
    return result;
}

// ============================================================================
// 3. Свизлинг делегатов (SSL Pinning bypass + сбор ответов по чанкам)
// ============================================================================

static void HookDelegateClass(Class delegateClass) {
    if (!delegateClass) return;

    static NSMutableSet<NSString *> *hookedClasses;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        hookedClasses = [NSMutableSet set];
    });

    NSString *clsName = NSStringFromClass(delegateClass);
    @synchronized (hookedClasses) {
        if ([hookedClasses containsObject:clsName]) return;
        [hookedClasses addObject:clsName];
    }

    // 3.1. Bypass SSL Pinning: URLSession:didReceiveChallenge:completionHandler:
    SEL sessionChallengeSel = @selector(URLSession:didReceiveChallenge:completionHandler:);
    IMP sessionChallengeIMP = imp_implementationWithBlock(^(id self, NSURLSession *session, NSURLAuthenticationChallenge *challenge, void (^completionHandler)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
        (void)self;
        (void)session;
        if ([challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust] &&
            challenge.protectionSpace.serverTrust != NULL) {
            NSURLCredential *cred = [NSURLCredential credentialForTrust:challenge.protectionSpace.serverTrust];
            completionHandler(NSURLSessionAuthChallengeUseCredential, cred);
            return;
        }
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
    });
    class_replaceMethod(delegateClass, sessionChallengeSel, sessionChallengeIMP, "v@:@@@?");

    // 3.2. Bypass SSL Pinning (task-level): URLSession:task:didReceiveChallenge:completionHandler:
    SEL taskChallengeSel = @selector(URLSession:task:didReceiveChallenge:completionHandler:);
    IMP taskChallengeIMP = imp_implementationWithBlock(^(id self, NSURLSession *session, NSURLSessionTask *task, NSURLAuthenticationChallenge *challenge, void (^completionHandler)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
        (void)self;
        (void)session;
        (void)task;
        if ([challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust] &&
            challenge.protectionSpace.serverTrust != NULL) {
            NSURLCredential *cred = [NSURLCredential credentialForTrust:challenge.protectionSpace.serverTrust];
            completionHandler(NSURLSessionAuthChallengeUseCredential, cred);
            return;
        }
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
    });
    class_replaceMethod(delegateClass, taskChallengeSel, taskChallengeIMP, "v@:@@@@?");

    // 3.3. Сбор чанков: URLSession:dataTask:didReceiveData:
    SEL didReceiveDataSel = @selector(URLSession:dataTask:didReceiveData:);
    Method origReceiveMethod = class_getInstanceMethod(delegateClass, didReceiveDataSel);
    IMP origReceiveIMP = origReceiveMethod ? method_getImplementation(origReceiveMethod) : NULL;

    IMP hookedReceiveIMP = imp_implementationWithBlock(^(id self, NSURLSession *session, NSURLSessionDataTask *dataTask, NSData *data) {
        BufferAppendData(dataTask, data);
        if (origReceiveIMP) {
            ((void (*)(id, SEL, NSURLSession *, NSURLSessionDataTask *, NSData *))origReceiveIMP)(self, didReceiveDataSel, session, dataTask, data);
        }
    });
    class_replaceMethod(delegateClass, didReceiveDataSel, hookedReceiveIMP, "v@:@@@");

    // 3.4. Завершение задачи: URLSession:task:didCompleteWithError:
    SEL didCompleteSel = @selector(URLSession:task:didCompleteWithError:);
    Method origCompleteMethod = class_getInstanceMethod(delegateClass, didCompleteSel);
    IMP origCompleteIMP = origCompleteMethod ? method_getImplementation(origCompleteMethod) : NULL;

    IMP hookedCompleteIMP = imp_implementationWithBlock(^(id self, NSURLSession *session, NSURLSessionTask *task, NSError *error) {
        NSData *fullBody = BufferPopData(task);
        LogResponse(@"DELEGATE", task.response, fullBody, error);
        if (origCompleteIMP) {
            ((void (*)(id, SEL, NSURLSession *, NSURLSessionTask *, NSError *))origCompleteIMP)(self, didCompleteSel, session, task, error);
        }
    });
    class_replaceMethod(delegateClass, didCompleteSel, hookedCompleteIMP, "v@:@@@");
}

// ============================================================================
// 4. Свизлинг NSURLSession
// ============================================================================

static void SwizzleMethod(Class cls, SEL origSel, SEL swizSel, BOOL isClassMethod) {
    Class targetCls = isClassMethod ? object_getClass(cls) : cls;
    Method origMethod = class_getInstanceMethod(targetCls, origSel);
    Method swizMethod = class_getInstanceMethod(targetCls, swizSel);
    if (!origMethod || !swizMethod) return;

    if (class_addMethod(targetCls, origSel, method_getImplementation(swizMethod), method_getTypeEncoding(swizMethod))) {
        class_replaceMethod(targetCls, swizSel, method_getImplementation(origMethod), method_getTypeEncoding(origMethod));
    } else {
        method_exchangeImplementations(origMethod, swizMethod);
    }
}

@interface NSURLSession (RebaseSniffer)
@end

@implementation NSURLSession (RebaseSniffer)

+ (NSURLSession *)rebase_sessionWithConfiguration:(NSURLSessionConfiguration *)configuration
                                         delegate:(id<NSURLSessionDelegate>)delegate
                                    delegateQueue:(NSOperationQueue *)queue {
    if (delegate) {
        HookDelegateClass([delegate class]);
    }
    return [self rebase_sessionWithConfiguration:configuration delegate:delegate delegateQueue:queue];
}

- (NSURLSessionDataTask *)rebase_dataTaskWithRequest:(NSURLRequest *)request
                                   completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    if (!completionHandler) {
        LogRequest(@"DATA-DELEGATE", request, nil);
        return [self rebase_dataTaskWithRequest:request completionHandler:nil];
    }

    LogRequest(@"DATA-BLOCK", request, nil);
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
        LogResponse(@"DATA-BLOCK", response, data, error);
        completionHandler(data, response, error);
    };
    return [self rebase_dataTaskWithRequest:request completionHandler:wrapped];
}

- (NSURLSessionDataTask *)rebase_dataTaskWithURL:(NSURL *)url
                               completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    NSURLRequest *req = url ? [NSURLRequest requestWithURL:url] : nil;
    if (!completionHandler) {
        LogRequest(@"URL-DELEGATE", req, nil);
        return [self rebase_dataTaskWithURL:url completionHandler:nil];
    }

    LogRequest(@"URL-BLOCK", req, nil);
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
        LogResponse(@"URL-BLOCK", response, data, error);
        completionHandler(data, response, error);
    };
    return [self rebase_dataTaskWithURL:url completionHandler:wrapped];
}

- (NSURLSessionUploadTask *)rebase_uploadTaskWithRequest:(NSURLRequest *)request
                                                fromData:(NSData *)bodyData
                                       completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    LogRequest(@"UPLOAD-BLOCK", request, bodyData);
    if (!completionHandler) {
        return [self rebase_uploadTaskWithRequest:request fromData:bodyData completionHandler:nil];
    }
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
        LogResponse(@"UPLOAD-BLOCK", response, data, error);
        completionHandler(data, response, error);
    };
    return [self rebase_uploadTaskWithRequest:request fromData:bodyData completionHandler:wrapped];
}

- (NSURLSessionDownloadTask *)rebase_downloadTaskWithRequest:(NSURLRequest *)request
                                           completionHandler:(void (^)(NSURL *, NSURLResponse *, NSError *))completionHandler {
    LogRequest(@"DOWNLOAD-BLOCK", request, nil);
    if (!completionHandler) {
        return [self rebase_downloadTaskWithRequest:request completionHandler:nil];
    }
    void (^wrapped)(NSURL *, NSURLResponse *, NSError *) = ^(NSURL *location, NSURLResponse *response, NSError *error) {
        NSString *info = [NSString stringWithFormat:@"Downloaded to: %@", location.path ?: @"<nil>"];
        LogResponse(@"DOWNLOAD-BLOCK", response, [info dataUsingEncoding:NSUTF8StringEncoding], error);
        completionHandler(location, response, error);
    };
    return [self rebase_downloadTaskWithRequest:request completionHandler:wrapped];
}

@end

// ============================================================================
// 5. Точка входа при загрузке dylib
// ============================================================================

__attribute__((constructor))
static void RebaseSnifferInit(void) {
    @autoreleasepool {
        gTaskBuffers = [NSMutableDictionary dictionary];
        gBufferQueue = dispatch_queue_create("com.rebase.traffic.buffers", DISPATCH_QUEUE_SERIAL);

        Class sessionCls = [NSURLSession class];
        SwizzleMethod(sessionCls,
                      @selector(sessionWithConfiguration:delegate:delegateQueue:),
                      @selector(rebase_sessionWithConfiguration:delegate:delegateQueue:),
                      YES);
        SwizzleMethod(sessionCls,
                      @selector(dataTaskWithRequest:completionHandler:),
                      @selector(rebase_dataTaskWithRequest:completionHandler:),
                      NO);
        SwizzleMethod(sessionCls,
                      @selector(dataTaskWithURL:completionHandler:),
                      @selector(rebase_dataTaskWithURL:completionHandler:),
                      NO);
        SwizzleMethod(sessionCls,
                      @selector(uploadTaskWithRequest:fromData:completionHandler:),
                      @selector(rebase_uploadTaskWithRequest:fromData:completionHandler:),
                      NO);
        SwizzleMethod(sessionCls,
                      @selector(downloadTaskWithRequest:completionHandler:),
                      @selector(rebase_downloadTaskWithRequest:completionHandler:),
                      NO);

        NSString *bundleId = [[NSBundle mainBundle] bundleIdentifier] ?: @"unknown";
        AppendTrafficLog([NSString stringWithFormat:@"ClawdAI_Bypass.dylib initialized. Bundle: %@", bundleId]);
    }
}
