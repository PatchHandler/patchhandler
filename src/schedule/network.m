#import <Foundation/Foundation.h>
#import <Network/Network.h>

// One local path observation. ARC keeps callback state alive after a timeout.
int ph_unmetered_path(void) {
    @autoreleasepool {
        if (@available(macOS 10.15, *)) {
            nw_path_monitor_t monitor = nw_path_monitor_create();
            if (!monitor) return -1;
            dispatch_semaphore_t done = dispatch_semaphore_create(0);
            dispatch_queue_t queue = dispatch_queue_create("com.patchhandler.cost", DISPATCH_QUEUE_SERIAL);
            __block int result = -1;
            __block BOOL received = NO;
            nw_path_monitor_set_queue(monitor, queue);
            nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
                if (received) return;
                received = YES;
                if (nw_path_get_status(path) == nw_path_status_satisfied) {
                    result = !nw_path_is_expensive(path) && !nw_path_is_constrained(path);
                }
                dispatch_semaphore_signal(done);
            });
            nw_path_monitor_start(monitor);
            long timeout = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
            nw_path_monitor_cancel(monitor);
            return timeout ? -1 : result;
        }
        return -1;
    }
}
