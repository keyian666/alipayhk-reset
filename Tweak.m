// AlipayHKReset —— AlipayHK (com.alipay.wallethk) 设备身份重置
// 目标: iOS 15.x + TrollStore / LiveContainer
//
// 逆向依据 (AlipayHK 7.7.3, __objc_methname 段核对过的真 selector):
//   设备标识:
//     - UTDID   : UTDIDHelper / UTDIDKeychainItemWrapper / UTDIDPersistentConf /
//                 UTDIDPersistentFile, keychain service = com.UTDID
//     - APDID   : apdid / apDid / apdidtoken / apdidChanged / apdidTokenByMode:
//                 (服务端下发设备护照, 和数美 SMID 同性质)
//     - 本地 ID : multiDeviceIdentifier / amf_UniqueDeviceIdentifier /
//                 amf_UniqueGlobalDeviceIdentifier / deviceIdentifier
//   越狱检测:
//     isJailbreak / isJailbreaked / isJailbroken / jailbreaked /
//     MADetectJailbroken / MADetectJailbrokenV2 / jailBreakInfo / isSubStrategyOpen
//
// 设计取舍 (重要):
//   1) 不伪造 utdid / apdid / apdidtoken 的字符串, 只清存储让 SDK 重新注册。
//      APDID 是服务端 token, 本地编假串会握手对不上; 清干净重注册才是真新设备。
//   2) 不碰 advertisingIdentifier。支付宝有明确的反制:
//        ap_ASIdentifierManagerAdvertisingIdentifierHookRollback
//        ig_asidentifiermanager_advertisingidentifier_hook_rollback
//      它检测到 IDFA 被 hook 会回滚, 等于主动上报"环境被改"。
//   3) 不碰 deviceId / deviceIdentifier 这类过泛的 selector, 避免破坏接口参数。
//
// 纯 Objective-C, 零 Logos 指令, 不依赖 CydiaSubstrate / ElleKit。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <CommonCrypto/CommonDigest.h>
#import <sys/sysctl.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <dlfcn.h>
#import <unistd.h>
#import <string.h>
#import <stdlib.h>
#import <errno.h>

#pragma mark - ========== 伪装画像 ==========

// AlipayHK 与云闪付用同一套画像: iPhone10,1 (iPhone 8)
// 4.7" 750x1334 @2x / Touch ID / 2GB / A11, 与 SE2 屏幕物理参数完全一致, UI 不需要改。
#define ALI_FAKE_MACHINE   "iPhone10,1"
#define ALI_FAKE_MODEL     "D20AP"
#define ALI_FAKE_MEMSIZE   (2ULL * 1024 * 1024 * 1024)

#define ALI_BUNDLE_ID      "com.alipay.wallethk"

#pragma mark - ========== 锚点 ==========

static NSString *ALIAnchorPath(void) {
    static NSString *p = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *base = docs.count ? docs[0] : NSTemporaryDirectory();
        p = [base stringByAppendingPathComponent:@".ali_anchor"];
    });
    return p;
}

static NSString *ALIAnchor(void) {
    static NSString *anchor = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *path = ALIAnchorPath();
        NSString *s = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
        if (s.length == 36) {
            anchor = [s copy];
            return;
        }
        anchor = [[[NSUUID UUID] UUIDString] copy];
        [anchor writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    });
    return anchor;
}

static NSUUID *ALIDeriveUUID(const char *salt) {
    NSString *seed = [NSString stringWithFormat:@"%@|%s", ALIAnchor(), salt];
    NSData *data = [seed dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char d[CC_SHA256_DIGEST_LENGTH] = {0};
    CC_SHA256(data.bytes, (CC_LONG)data.length, d);

    unsigned char u[16];
    memcpy(u, d, 16);
    u[6] = (unsigned char)((u[6] & 0x0F) | 0x40);
    u[8] = (unsigned char)((u[8] & 0x3F) | 0x80);
    return [[NSUUID alloc] initWithUUIDBytes:u];
}

static inline NSString *ALIDeriveUUIDString(const char *salt) {
    return [ALIDeriveUUID(salt) UUIDString];
}

// 派生一个 UTDID 形状的不透明 token (32 位大小写混合字母数字),
// 仅用于本地 getter, 不作为 UTDID 真值写回存储。
static NSString *ALIDeriveOpaqueToken(const char *salt, NSUInteger length) {
    static const char *alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    NSString *seed = [NSString stringWithFormat:@"%@|tok|%s", ALIAnchor(), salt];
    NSMutableString *out = [NSMutableString stringWithCapacity:length];
    NSUInteger produced = 0;
    NSUInteger round = 0;
    while (produced < length) {
        NSString *block = [NSString stringWithFormat:@"%@|%lu", seed, (unsigned long)round];
        NSData *data = [block dataUsingEncoding:NSUTF8StringEncoding];
        unsigned char d[CC_SHA256_DIGEST_LENGTH] = {0};
        CC_SHA256(data.bytes, (CC_LONG)data.length, d);
        for (int i = 0; i < CC_SHA256_DIGEST_LENGTH && produced < length; i++) {
            [out appendFormat:@"%c", alphabet[d[i] % 62]];
            produced++;
        }
        round++;
    }
    return out;
}

static double ALIDeriveFraction(const char *salt) {
    NSString *seed = [NSString stringWithFormat:@"%@|frac|%s", ALIAnchor(), salt];
    NSData *data = [seed dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char d[CC_SHA256_DIGEST_LENGTH] = {0};
    CC_SHA256(data.bytes, (CC_LONG)data.length, d);
    unsigned int v = 0;
    memcpy(&v, d, sizeof(v));
    return (double)(v % 1000000u) / 1000000.0;
}

#pragma mark - ========== 自检输出 ==========

static NSString *ALIStatusPath(void) {
    return [[ALIAnchorPath() stringByDeletingLastPathComponent]
            stringByAppendingPathComponent:@".ali_status.txt"];
}

static void ALIAppendStatus(NSString *text) {
    NSString *path = ALIStatusPath();
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) {
        [text writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        return;
    }
    @try {
        [fh seekToEndOfFile];
        [fh writeData:[text dataUsingEncoding:NSUTF8StringEncoding]];
    } @finally {
        [fh closeFile];
    }
}

static NSString *ALIReadSysctlString(int (*fn)(const char *, void *, size_t *, void *, size_t),
                                     const char *key) {
    if (!fn) return @"空指针";
    char buf[256] = {0};
    size_t len = sizeof(buf);
    if (fn(key, buf, &len, NULL, 0) != 0) return @"读取失败";
    return [NSString stringWithUTF8String:buf] ?: @"解码失败";
}

static unsigned long long ALIReadSysctlU64(int (*fn)(const char *, void *, size_t *, void *, size_t),
                                           const char *key) {
    if (!fn) return 0;
    unsigned long long v = 0;
    size_t len = sizeof(v);
    if (fn(key, &v, &len, NULL, 0) != 0) return 0;
    return v;
}

#pragma mark - ========== Keychain / 存储清理 ==========

static NSUInteger ALIPurgeKeychain(void) {
    NSArray *classes = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword,
        (__bridge id)kSecClassKey,
        (__bridge id)kSecClassCertificate,
        (__bridge id)kSecClassIdentity,
    ];
    NSUInteger removed = 0;

    for (id cls in classes) {
        CFTypeRef found = NULL;
        NSDictionary *query = @{
            (__bridge id)kSecClass:            cls,
            (__bridge id)kSecReturnAttributes: @YES,
            (__bridge id)kSecMatchLimit:       (__bridge id)kSecMatchLimitAll,
        };
        OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
        if (st != errSecSuccess || found == NULL) continue;

        NSArray *items = (__bridge_transfer NSArray *)found;
        for (NSDictionary *attr in items) {
            if (![attr isKindOfClass:[NSDictionary class]]) continue;

            NSMutableDictionary *del = [@{(__bridge id)kSecClass: cls} mutableCopy];
            NSArray *idKeys = @[
                (__bridge id)kSecAttrService,
                (__bridge id)kSecAttrAccount,
                (__bridge id)kSecAttrAccessGroup,
                (__bridge id)kSecAttrGeneric,
                (__bridge id)kSecAttrApplicationTag,
                (__bridge id)kSecAttrServer,
                (__bridge id)kSecAttrProtocol,
            ];
            for (NSString *k in idKeys) {
                if (attr[k]) del[k] = attr[k];
            }
            if (del.count <= 1) continue;
            if (SecItemDelete((__bridge CFDictionaryRef)del) == errSecSuccess) removed++;
        }
    }
    return removed;
}

static BOOL ALIKeyLooksLikeIdentity(NSString *key) {
    static NSArray<NSString *> *needles = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        needles = @[ @"device", @"uuid", @"idfa", @"idfv", @"utdid", @"apdid",
                     @"apdidtoken", @"token", @"udid", @"fingerprint", @"secstore" ];
    });
    NSString *lk = key.lowercaseString;
    for (NSString *n in needles) {
        if ([lk containsString:n]) return YES;
    }
    return NO;
}

static NSUInteger ALIPurgeDefaults(void) {
    NSArray *targets = @[ @(0), @ALI_BUNDLE_ID, @"com.alipay", @"UTDID",
                          @"com.UTDID", @"hk.alipay.wallethk" ];
    NSUInteger removed = 0;

    for (id t in targets) {
        NSUserDefaults *ud = [t isKindOfClass:[NSString class]]
            ? [[NSUserDefaults alloc] initWithSuiteName:t]
            : [NSUserDefaults standardUserDefaults];
        if (!ud) continue;

        NSDictionary *all = [ud dictionaryRepresentation];
        if (![all isKindOfClass:[NSDictionary class]]) continue;

        for (NSString *k in all.allKeys) {
            if (ALIKeyLooksLikeIdentity(k)) { [ud removeObjectForKey:k]; removed++; }
        }
        [ud synchronize];
    }
    return removed;
}

// 递归删除名字里带 utdid / apdid 的文件与目录 (浅层, 限制深度防误伤)
static NSUInteger ALIPurgeIdentityFiles(NSString *root, int depth) {
    if (depth > 3 || !root) return 0;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *err = nil;
    NSArray<NSString *> *names = [fm contentsOfDirectoryAtPath:root error:&err];
    if (!names) return 0;

    NSUInteger removed = 0;
    for (NSString *name in names) {
        NSString *full = [root stringByAppendingPathComponent:name];
        NSString *lower = name.lowercaseString;

        if ([lower containsString:@"utdid"] || [lower containsString:@"apdid"]) {
            if ([fm removeItemAtPath:full error:NULL]) removed++;
            continue;
        }

        BOOL isDir = NO;
        if ([fm fileExistsAtPath:full isDirectory:&isDir] && isDir) {
            // 只往下钻一层常见容器, 不做全盘遍历
            if ([lower isEqualToString:@"library"] || [lower isEqualToString:@"documents"] ||
                [lower isEqualToString:@"application support"] || [lower isEqualToString:@"caches"] ||
                [lower isEqualToString:@"preferences"] || [lower isEqualToString:@"files"]) {
                removed += ALIPurgeIdentityFiles(full, depth + 1);
            }
        }
    }
    return removed;
}

static NSUInteger ALIPurgeCaches(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSUInteger removed = 0;

    NSArray *libs = NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES);
    if (libs.count) {
        NSString *lib = libs[0];
        for (NSString *sub in @[ @"Caches", @"Preferences", @"WebKit", @"HTTPStorages" ]) {
            NSString *p = [lib stringByAppendingPathComponent:sub];
            if ([fm fileExistsAtPath:p]) {
                if ([fm removeItemAtPath:p error:NULL]) removed++;
            }
        }
    }

    // UTDIDPersistentFile / apdid 缓存
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (docs.count) removed += ALIPurgeIdentityFiles(docs[0], 0);
    if (libs.count) removed += ALIPurgeIdentityFiles(libs[0], 0);

    return removed;
}

#pragma mark - ========== fishhook (精简版) ==========

struct ALI_Rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

struct ALI_RebindEntry {
    struct ALI_Rebinding *items;
    size_t count;
    struct ALI_RebindEntry *next;
};

static struct ALI_RebindEntry *ALI_entries = NULL;

static void ALI_append_entry(struct ALI_RebindEntry *e) {
    e->next = ALI_entries;
    ALI_entries = e;
}

static void ALI_rebind_section(const struct section_64 *sec,
                               intptr_t slide,
                               const struct nlist_64 *symtab,
                               const char *strtab,
                               const uint32_t *indirect) {
    if (!sec->size) return;

    uint32_t count = (uint32_t)(sec->size / sizeof(void *));
    void **bindings = (void **)((uintptr_t)slide + (uintptr_t)sec->addr);
    if (!bindings) return;

    for (uint32_t j = 0; j < count; j++) {
        uint32_t idx = indirect[sec->reserved1 + j];
        if (idx == INDIRECT_SYMBOL_LOCAL || idx == INDIRECT_SYMBOL_ABS) continue;
        if (idx == (uint32_t)-1) continue;

        const char *sym = strtab + symtab[idx].n_un.n_strx;
        if (!sym || !*sym) continue;
        if (sym[0] == '_') sym++;

        for (struct ALI_RebindEntry *e = ALI_entries; e; e = e->next) {
            for (size_t i = 0; i < e->count; i++) {
                if (strcmp(sym, e->items[i].name) != 0) continue;

                void *orig = bindings[j];
                if (!orig) continue;
                if (e->items[i].replaced && *(e->items[i].replaced) == NULL) {
                    *(e->items[i].replaced) = orig;
                }

                vm_address_t page = (vm_address_t)((uintptr_t)&bindings[j] &
                                                   ~(uintptr_t)(getpagesize() - 1));
                vm_size_t len = (vm_size_t)getpagesize() * 2;
                vm_protect(mach_task_self(), page, len, false,
                           VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                bindings[j] = e->items[i].replacement;
                vm_protect(mach_task_self(), page, len, false, VM_PROT_READ);
            }
        }
    }
}

static void ALI_rebind_image(const struct mach_header_64 *mh, intptr_t slide) {
    if (!mh) return;

    const struct segment_command_64 *linkedit = NULL;
    const struct segment_command_64 *segs[2] = { NULL, NULL };
    const struct symtab_command *symtabCmd = NULL;
    const struct dysymtab_command *dysymtabCmd = NULL;

    uintptr_t cursor = (uintptr_t)mh + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cursor;
        if (lc->cmdsize == 0) break;

        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)lc;
            if (strcmp(sc->segname, "__LINKEDIT") == 0)        linkedit = sc;
            else if (strcmp(sc->segname, "__DATA") == 0)       segs[0] = sc;
            else if (strcmp(sc->segname, "__DATA_CONST") == 0) segs[1] = sc;
        } else if (lc->cmd == LC_SYMTAB) {
            symtabCmd = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtabCmd = (const struct dysymtab_command *)lc;
        }
        cursor += lc->cmdsize;
    }

    if (!linkedit || !symtabCmd || !dysymtabCmd) return;

    uintptr_t linkedit_base = (uintptr_t)slide
                            + (uintptr_t)linkedit->vmaddr
                            - (uintptr_t)linkedit->fileoff;

    const struct nlist_64 *symtab = (const struct nlist_64 *)(linkedit_base + symtabCmd->symoff);
    const char *strtab = (const char *)(linkedit_base + symtabCmd->stroff);
    const uint32_t *indirect = (const uint32_t *)(linkedit_base + dysymtabCmd->indirectsymoff);
    if (!symtab || !strtab || !indirect) return;

    for (int s = 0; s < 2; s++) {
        const struct segment_command_64 *seg = segs[s];
        if (!seg) continue;

        const struct section_64 *sect = (const struct section_64 *)
            ((const char *)seg + sizeof(struct segment_command_64));
        for (uint32_t k = 0; k < seg->nsects; k++) {
            uint32_t type = sect[k].flags & SECTION_TYPE;
            if (type == S_LAZY_SYMBOL_POINTERS || type == S_NON_LAZY_SYMBOL_POINTERS) {
                ALI_rebind_section(&sect[k], slide, symtab, strtab, indirect);
            }
        }
    }
}

static void ALI_rebind_callback(const struct mach_header *mh, intptr_t slide) {
    if (!mh) return;
    if (mh->magic != MH_MAGIC_64) return;
    ALI_rebind_image((const struct mach_header_64 *)mh, slide);
}

static void ALI_rebind_all(void) {
    uint32_t total = _dyld_image_count();
    for (uint32_t i = 0; i < total; i++) {
        ALI_rebind_callback(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
    }
    _dyld_register_func_for_add_image(ALI_rebind_callback);
}

#pragma mark - ========== 被拦截的 C 函数 ==========

static int (*ALI_orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static int (*ALI_orig_UIApplicationMain)(int, char *[], NSString *, NSString *) = NULL;

static int ALI_fake_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                 void *newp, size_t newlen) {
    if (name && newp == NULL) {
        const char *strval = NULL;
        char bootbuf[37] = {0};

        if (strcmp(name, "hw.machine") == 0) {
            strval = ALI_FAKE_MACHINE;
        } else if (strcmp(name, "hw.model") == 0) {
            strval = ALI_FAKE_MODEL;
        } else if (strcmp(name, "kern.bootsessionuuid") == 0) {
            static char cached[37] = {0};
            if (!cached[0]) {
                NSString *u = [[NSUUID UUID] UUIDString];
                memcpy(cached, u.UTF8String, sizeof(cached) - 1);
            }
            memcpy(bootbuf, cached, sizeof(bootbuf) - 1);
            strval = bootbuf;
        }

        if (strval) {
            size_t need = strlen(strval) + 1;
            if (oldp == NULL) {
                if (oldlenp) *oldlenp = need;
                return 0;
            }
            if (oldlenp == NULL) return EINVAL;
            if (*oldlenp < need) { *oldlenp = need; return ENOMEM; }
            memcpy(oldp, strval, need);
            *oldlenp = need;
            return 0;
        }

        if (strcmp(name, "hw.memsize") == 0) {
            unsigned long long numval = ALI_FAKE_MEMSIZE;
            size_t need = sizeof(numval);
            if (oldp == NULL) {
                if (oldlenp) *oldlenp = need;
                return 0;
            }
            if (oldlenp == NULL) return EINVAL;
            if (*oldlenp < need) { *oldlenp = need; return ENOMEM; }
            memcpy(oldp, &numval, need);
            *oldlenp = need;
            return 0;
        }
    }

    if (ALI_orig_sysctlbyname) {
        return ALI_orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    }
    return ENOTSUP;
}

#pragma mark - ========== swizzle 工具 ==========

static Method ALIFindMethod(Class cls, SEL sel) {
    for (Class c = cls; c != Nil; c = class_getSuperclass(c)) {
        unsigned int n = 0;
        Method *ms = class_copyMethodList(c, &n);
        Method found = NULL;
        for (unsigned int i = 0; i < n; i++) {
            if (method_getName(ms[i]) == sel) { found = ms[i]; break; }
        }
        if (ms) free(ms);
        if (found) return found;
    }
    return NULL;
}

static BOOL ALISwizzleClassSelObject(const char *clsName, const char *selCStr, id (^value)(void)) {
    Class cls = objc_getClass(clsName);
    if (!cls) return NO;
    Method m = ALIFindMethod(cls, sel_registerName(selCStr));
    if (!m) return NO;

    NSUInteger nargs = method_getNumberOfArguments(m) - 2;
    IMP imp = NULL;
    if (nargs == 0) {
        imp = imp_implementationWithBlock(^id(id s){ return value(); });
    } else if (nargs == 1) {
        imp = imp_implementationWithBlock(^id(id s, id a){ return value(); });
    } else if (nargs == 2) {
        imp = imp_implementationWithBlock(^id(id s, id a, id b){ return value(); });
    }
    if (!imp) return NO;
    method_setImplementation(m, imp);
    return YES;
}

static BOOL ALISwizzleClassSelU64(const char *clsName, const char *selCStr, unsigned long long value) {
    Class cls = objc_getClass(clsName);
    if (!cls) return NO;
    Method m = ALIFindMethod(cls, sel_registerName(selCStr));
    if (!m) return NO;
    if (method_getNumberOfArguments(m) != 2) return NO;

    IMP imp = imp_implementationWithBlock(^unsigned long long(id s){ return value; });
    if (!imp) return NO;
    method_setImplementation(m, imp);
    return YES;
}

// 全类扫描: 只用于名字独一无二的支付宝 selector
static NSUInteger ALISwizzleSelReturnObject(const char *selCStr, id (^value)(void)) {
    SEL sel = sel_registerName(selCStr);
    NSUInteger replaced = 0;
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    if (!classes) return 0;

    for (unsigned int i = 0; i < count; i++) {
        unsigned int mcount = 0;
        Method *methods = class_copyMethodList(classes[i], &mcount);
        if (!methods) continue;

        for (unsigned int j = 0; j < mcount; j++) {
            if (method_getName(methods[j]) != sel) continue;

            NSUInteger nargs = method_getNumberOfArguments(methods[j]) - 2;
            IMP imp = NULL;
            if (nargs == 0) {
                imp = imp_implementationWithBlock(^id(id s){ return value(); });
            } else if (nargs == 1) {
                imp = imp_implementationWithBlock(^id(id s, id a){ return value(); });
            } else if (nargs == 2) {
                imp = imp_implementationWithBlock(^id(id s, id a, id b){ return value(); });
            } else if (nargs == 3) {
                imp = imp_implementationWithBlock(^id(id s, id a, id b, id c){ return value(); });
            }
            if (imp) { method_setImplementation(methods[j], imp); replaced++; }
        }
        free(methods);
    }
    free(classes);
    return replaced;
}

static NSUInteger ALISwizzleSelReturnNO(const char *selCStr) {
    SEL sel = sel_registerName(selCStr);
    NSUInteger replaced = 0;
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    if (!classes) return 0;

    for (unsigned int i = 0; i < count; i++) {
        unsigned int mcount = 0;
        Method *methods = class_copyMethodList(classes[i], &mcount);
        if (!methods) continue;

        for (unsigned int j = 0; j < mcount; j++) {
            if (method_getName(methods[j]) != sel) continue;

            NSUInteger nargs = method_getNumberOfArguments(methods[j]) - 2;
            IMP imp = NULL;
            if (nargs == 0) {
                imp = imp_implementationWithBlock(^BOOL(id s){ return NO; });
            } else if (nargs == 1) {
                imp = imp_implementationWithBlock(^BOOL(id s, id a){ return NO; });
            } else if (nargs == 2) {
                imp = imp_implementationWithBlock(^BOOL(id s, id a, id b){ return NO; });
            }
            if (imp) { method_setImplementation(methods[j], imp); replaced++; }
        }
        free(methods);
    }
    free(classes);
    return replaced;
}

#pragma mark - ========== App 专属钩子 (等目标类加载完再装) ==========

static void ALIInstallAppHooks(const char *phase) {
    @autoreleasepool {
        NSMutableString *log = [NSMutableString string];
        [log appendFormat:@"\n--- App 钩子安装阶段: %s ---\n", phase];

        // 本地生成的设备标识 (不碰 utdid / apdid / apdidtoken: 那两个要服务端重发)
        NSUInteger cMulti = ALISwizzleSelReturnObject("multiDeviceIdentifier", ^{
            return (id)ALIDeriveUUIDString("multi-device");
        });
        NSUInteger cAmf = ALISwizzleSelReturnObject("amf_UniqueDeviceIdentifier", ^{
            return (id)ALIDeriveOpaqueToken("amf-unique", 40);
        });
        NSUInteger cAmfG = ALISwizzleSelReturnObject("amf_UniqueGlobalDeviceIdentifier", ^{
            return (id)ALIDeriveOpaqueToken("amf-global", 40);
        });

        [log appendFormat:@"  multiDeviceIdentifier            : %lu\n", (unsigned long)cMulti];
        [log appendFormat:@"  amf_UniqueDeviceIdentifier       : %lu\n", (unsigned long)cAmf];
        [log appendFormat:@"  amf_UniqueGlobalDeviceIdentifier : %lu\n", (unsigned long)cAmfG];

        // 越狱检测 -> NO
        static const char *noSels[] = {
            "isJailbreak", "isJailbreaked", "isJailbroken", "jailbreaked",
            "MADetectJailbroken", "MADetectJailbrokenV2", "isSubStrategyOpen",
            "checkJailbreak", "isDeviceJailbroken",
        };
        NSUInteger jailTotal = 0;
        [log appendString:@"  越狱检测:\n"];
        for (size_t i = 0; i < sizeof(noSels) / sizeof(noSels[0]); i++) {
            NSUInteger n = ALISwizzleSelReturnNO(noSels[i]);
            jailTotal += n;
            if (n > 0) [log appendFormat:@"    %-26s : %lu\n", noSels[i], (unsigned long)n];
        }
        [log appendFormat:@"  越狱检测合计 : %lu\n", (unsigned long)jailTotal];

        ALIAppendStatus(log);
    }
}

static int ALI_fake_UIApplicationMain(int argc, char *argv[],
                                      NSString *principalClassName,
                                      NSString *delegateClassName) {
    ALIInstallAppHooks("UIApplicationMain");
    if (ALI_orig_UIApplicationMain) {
        return ALI_orig_UIApplicationMain(argc, argv, principalClassName, delegateClassName);
    }
    return 0;
}

#pragma mark - ========== 启动逻辑 ==========

__attribute__((constructor, used))
static void AlipayHKResetInit(void) {
    @autoreleasepool {
        NSMutableString *log = [NSMutableString string];

        NSString *anchorPath = ALIAnchorPath();
        NSString *rerollPath = [[anchorPath stringByDeletingLastPathComponent]
                                stringByAppendingPathComponent:@".ali_reroll"];
        NSFileManager *fm = [NSFileManager defaultManager];

        BOOL fresh  = ![fm fileExistsAtPath:anchorPath];
        BOOL reroll = [fm fileExistsAtPath:rerollPath];

        [log appendFormat:@"=== AlipayHKReset v1 自检 ===\n"];
        [log appendFormat:@"时间     : %@\n", [NSDate date]];
        [log appendFormat:@"bundle   : %@\n", [[NSBundle mainBundle] bundleIdentifier] ?: @"(未知)"];
        [log appendFormat:@"首次运行 : %@    重滚标记 : %@\n", fresh ? @"是" : @"否", reroll ? @"是" : @"否"];

        if (fresh || reroll) {
            NSUInteger kc  = ALIPurgeKeychain();
            NSUInteger ud  = ALIPurgeDefaults();
            NSUInteger fc  = ALIPurgeCaches();
            (void)ALIAnchor();
            if (reroll) [fm removeItemAtPath:rerollPath error:NULL];
            [log appendFormat:@"清理动作 : Keychain %lu 项 / Defaults %lu 键 / 文件缓存 %lu 项\n",
                (unsigned long)kc, (unsigned long)ud, (unsigned long)fc];
        } else {
            [log appendString:@"清理动作 : 锚点已存在, 跳过(身份保持稳定)\n"];
        }

        [log appendFormat:@"锚点     : %@\n", ALIAnchor()];
        [log appendFormat:@"派生 IDFV: %@\n", ALIDeriveUUIDString("idfv")];
        [log appendFormat:@"multiDev : %@\n", ALIDeriveUUIDString("multi-device")];
        [log appendFormat:@"amfUnique: %@\n", ALIDeriveOpaqueToken("amf-unique", 40)];

        // ---- fishhook: sysctlbyname + UIApplicationMain ----
        struct ALI_RebindEntry *e = (struct ALI_RebindEntry *)malloc(sizeof(struct ALI_RebindEntry));
        if (e) {
            e->items = (struct ALI_Rebinding *)malloc(sizeof(struct ALI_Rebinding) * 2);
            if (e->items) {
                e->items[0].name        = "sysctlbyname";
                e->items[0].replacement = (void *)ALI_fake_sysctlbyname;
                e->items[0].replaced    = (void **)&ALI_orig_sysctlbyname;

                e->items[1].name        = "UIApplicationMain";
                e->items[1].replacement = (void *)ALI_fake_UIApplicationMain;
                e->items[1].replaced    = (void **)&ALI_orig_UIApplicationMain;

                e->count = 2;
                ALI_append_entry(e);
                ALI_rebind_all();
            } else {
                free(e);
            }
        }

        [log appendFormat:@"\n[sysctl] 重绑: %@\n",
            ALI_orig_sysctlbyname ? @"成功" : @"失败(未找到符号)"];
        [log appendFormat:@"  hw.machine 经钩子          = %@\n",
            ALIReadSysctlString(ALI_fake_sysctlbyname, "hw.machine")];
        [log appendFormat:@"  hw.machine 经捕获原始指针  = %@\n",
            ALIReadSysctlString(ALI_orig_sysctlbyname, "hw.machine")];
        {
            int (*real)(const char *, void *, size_t *, void *, size_t) =
                (int (*)(const char *, void *, size_t *, void *, size_t))
                    dlsym(RTLD_DEFAULT, "sysctlbyname");
            [log appendFormat:@"  hw.machine 经 dlsym 直读   = %@   <-- 设备真身\n",
                ALIReadSysctlString(real, "hw.machine")];
            [log appendFormat:@"  hw.memsize 经 dlsym 直读   = %llu\n",
                ALIReadSysctlU64(real, "hw.memsize")];
        }
        [log appendFormat:@"  UIApplicationMain 重绑     : %@\n",
            ALI_orig_UIApplicationMain ? @"成功" : @"失败(未找到符号)"];

        // ---- 系统类: 类限定 ----
        BOOL okIDFV = ALISwizzleClassSelObject("UIDevice", "identifierForVendor", ^{
            return (id)ALIDeriveUUID("idfv");
        });
        BOOL okMem = ALISwizzleClassSelU64("NSProcessInfo", "physicalMemory",
                                           (unsigned long long)ALI_FAKE_MEMSIZE);
        BOOL okDisk = ALISwizzleClassSelObject("NSFileManager",
                                               "attributesOfFileSystemForPath:error:", ^{
            double f = ALIDeriveFraction("disk");
            unsigned long long total = 64ULL * 1000 * 1000 * 1000;
            if (f > 0.66)      total = 256ULL * 1000 * 1000 * 1000;
            else if (f > 0.33) total = 128ULL * 1000 * 1000 * 1000;
            unsigned long long freeBytes =
                (unsigned long long)((double)total * (0.25 + ALIDeriveFraction("diskfree") * 0.5));
            return (id)@{
                NSFileSystemSize:     @(total),
                NSFileSystemFreeSize: @(freeBytes),
            };
        });

        [log appendString:@"\n[系统类]\n"];
        [log appendFormat:@"  UIDevice.identifierForVendor          : %@\n", okIDFV ? @"OK" : @"未找到"];
        [log appendFormat:@"  NSProcessInfo.physicalMemory          : %@\n", okMem  ? @"OK" : @"未找到"];
        [log appendFormat:@"  NSFileManager.attributesOfFileSystem  : %@\n", okDisk ? @"OK" : @"未找到"];
        [log appendString:@"  (advertisingIdentifier 刻意不 hook: 支付宝有 hook 回滚检测)\n"];

        [log writeToFile:ALIStatusPath()
              atomically:YES
                encoding:NSUTF8StringEncoding
                   error:NULL];

        ALIInstallAppHooks("constructor");
    }
}
