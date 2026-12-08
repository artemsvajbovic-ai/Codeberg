#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include "fishhook.h" // стандартный facebook/fishhook (fishhook.h + fishhook.c)

static NSString *LogFilePath(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return [paths.firstObject stringByAppendingPathComponent:@"net_log.txt"];
}

static void WriteLog(NSString *entry) {
    static dispatch_queue_t logQueue;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        logQueue = dispatch_queue_create("com.rebase.netlogger", DISPATCH_QUEUE_SERIAL);
    });

    dispatch_async(logQueue, ^{
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n----------------------------------------\n",
                          [NSDate date], entry];
        NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
        NSString *path = LogFilePath();
        if (![[NSFileManager defaultManager] fileExistsAtPath:path]) {
            [data writeToFile:path atomically:YES];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
            [fh seekToEndOfFile];
            [fh writeData:data];
            [fh closeFile];
        }
    });
}

// --- 1. Байпас SSL Pinning (Security.framework) ---
static bool (*orig_SecTrustEvaluateWithError)(SecTrustRef trust, CFErrorRef *error);
static bool hook_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error) {
    if (error) *error = NULL;
    return true;
}

static OSStatus (*orig_SecTrustEvaluate)(SecTrustRef trust, SecTrustResultType *result);
static OSStatus hook_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result) {
    if (result) *result = kSecTrustResultProceed;
    return errSecSuccess;
}

// --- 2. Перехват NSURLSession ---
@implementation NSURLSession (TrafficSniffer)

+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        // Хукаем Security API через fishhook
        struct rebinding rebindings[] = {
            {"SecTrustEvaluateWithError", (void *)hook_SecTrustEvaluateWithError, (void **)&orig_SecTrustEvaluateWithError},
            {"SecTrustEvaluate", (void *)hook_SecTrustEvaluate, (void **)&orig_SecTrustEvaluate}
        };
        rebind_symbols(rebindings, 2);

        // Свизлим dataTaskWithRequest:completionHandler:
        Class cls = [NSURLSession class];
        SEL origSel = @selector(dataTaskWithRequest:completionHandler:);
        SEL swizSel = @selector(rebase_dataTaskWithRequest:completionHandler:);
        Method origMethod = class_getInstanceMethod(cls, origSel);
        Method swizMethod = class_getInstanceMethod(cls, swizSel);
        method_exchangeImplementations(origMethod, swizMethod);

        WriteLog(@"[INIT] protocol.dylib loaded & hooks installed.");
    });
}

- (NSURLSessionDataTask *)rebase_dataTaskWithRequest:(NSURLRequest *)request
                                   completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler {
    NSMutableString *reqDump = [NSMutableString stringWithFormat:@"REQ %@ %@\nHeaders: %@\n",
                                request.HTTPMethod ?: @"GET",
                                request.URL.absoluteString,
                                request.allHTTPHeaderFields];
    if (request.HTTPBody.length > 0) {
        NSString *bodyStr = [[NSString alloc] initWithData:request.HTTPBody encoding:NSUTF8StringEncoding];
        [reqDump appendFormat:@"Body: %@\n", bodyStr ?: [NSString stringWithFormat:@"<binary %lu bytes>", (unsigned long)request.HTTPBody.length]];
    }
    WriteLog(reqDump);

    void (^wrappedHandler)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
        NSHTTPURLResponse *httpResp = (NSHTTPURLResponse *)response;
        NSMutableString *respDump = [NSMutableString stringWithFormat:@"RESP (%ld) %@\nHeaders: %@\n",
                                     (long)httpResp.statusCode,
                                     response.URL.absoluteString,
                                     httpResp.allHeaderFields];
        if (data.length > 0) {
            NSString *respStr = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            [respDump appendFormat:@"Body: %@\n", respStr ?: [NSString stringWithFormat:@"<binary %lu bytes>", (unsigned long)data.length]];
        }
        if (error) {
            [respDump appendFormat:@"Error: %@\n", error.localizedDescription];
        }
        WriteLog(respDump);

        if (completionHandler) {
            completionHandler(data, response, error);
        }
    };

    return [self rebase_dataTaskWithRequest:request completionHandler:wrappedHandler];
}

@end
