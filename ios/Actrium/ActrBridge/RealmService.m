#import <React/RCTBridgeModule.h>
#import <React/RCTEventEmitter.h>

// Export a Swift method under a JavaScript name that differs from its ObjC
// selector. Newer React Native versions only expose the underscored helper, so
// provide the public spelling the module declarations expect.
#ifndef RCT_EXTERN_REMAP_METHOD
#define RCT_EXTERN_REMAP_METHOD(js_name, method) _RCT_EXTERN_REMAP_METHOD(js_name, method, NO)
#endif

@interface RCT_EXTERN_MODULE(RealmService, RCTEventEmitter)

RCT_EXTERN_METHOD(call:(NSString *)tabId
                  route:(NSString *)route
                  payloadBase64:(NSString *)payloadBase64
                  timeoutMs:(nonnull NSNumber *)timeoutMs
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(upload:(NSString *)tabId
                  request:(NSDictionary *)request
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(subscribeServiceEvents:(NSString *)tabId
                  events:(NSArray<NSString *> *)events
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(subscribeServiceStream:(NSString *)tabId
                  streamId:(NSString *)streamId
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(unsubscribeServiceEvents:(NSString *)tabId
                  subscriptionId:(NSString *)subscriptionId)

RCT_EXTERN_REMAP_METHOD(callInWindow,
                 call:(NSString *)tabId
                 windowId:(NSString *)windowId
                 route:(NSString *)route
                 payloadBase64:(NSString *)payloadBase64
                 timeoutMs:(nonnull NSNumber *)timeoutMs
                 resolver:(RCTPromiseResolveBlock)resolve
                 rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_REMAP_METHOD(subscribeServiceEventsInWindow,
                 subscribeServiceEvents:(NSString *)tabId
                 windowId:(NSString *)windowId
                 events:(NSArray<NSString *> *)events
                 resolver:(RCTPromiseResolveBlock)resolve
                 rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_REMAP_METHOD(subscribeServiceStreamInWindow,
                 subscribeServiceStream:(NSString *)tabId
                 windowId:(NSString *)windowId
                 streamId:(NSString *)streamId
                 resolver:(RCTPromiseResolveBlock)resolve
                 rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_REMAP_METHOD(unsubscribeServiceEventsInWindow,
                 unsubscribeServiceEvents:(NSString *)tabId
                 windowId:(NSString *)windowId
                 subscriptionId:(NSString *)subscriptionId)

RCT_EXTERN_METHOD(listDiscoveryTabs:(NSString *)tabId
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(discover:(NSString *)tabId
                  sourceTabId:(NSString *)sourceTabId
                  sourceBindingId:(NSString *)sourceBindingId
                  requestId:(nonnull NSNumber *)requestId
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(getApplicationAssurance:(NSDictionary *)input
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(queryActrAssuranceDetail:(NSDictionary *)input
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

@end
