TARGET_NAME = ClawdAI_Bypass.dylib
ARCH = arm64
MIN_IOS = 15.0
SDK := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC := $(shell xcrun --sdk iphoneos -f clang)
CFLAGS = -arch $(ARCH) -isysroot $(SDK) -miphoneos-version-min=$(MIN_IOS) -fobjc-arc -Wall -Wextra -Wno-unused-parameter
LDFLAGS = -dynamiclib -framework Foundation -framework UIKit -framework StoreKit -framework Security -lobjc -install_name @executable_path/$(TARGET_NAME)

all: $(TARGET_NAME)

$(TARGET_NAME): Tweak.m
	$(CC) $(CFLAGS) $(LDFLAGS) Tweak.m -o $(TARGET_NAME) && ldid -S $(TARGET_NAME)

clean:
	rm -f $(TARGET_NAME)
