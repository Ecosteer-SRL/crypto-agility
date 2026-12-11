# auth:  graz
# ver:   1.8
# date:  11/12/2026
#
# Makefile for cipher providers, runtime-loading test infrastructure,
# and runtime-loading benchmark infrastructure.
#
# usage:
#	make clean
#	make debug
#	make release
#	make callgrind
#
# scripts:
#	src/tools/test_*.sh  normally use debug artifacts
#	src/tools/bench_*.sh normally use release artifacts

CC ?= g++
CFG ?= release

COMMON_SRC_DIR := ./src/ciphers
PADDING_SRC_DIR := ./src/padding
TOOLS_SRC_DIR := ./src/tools

COMMON_INC_DIR := ./include
COMMON_INC_CIPHERS_DIR := ./include/ciphers

ASCON_AEAD128_SRC_DIR := $(COMMON_SRC_DIR)/externals/ascon/asconaead128_ref
MLKEM_SRC_DIR := $(COMMON_SRC_DIR)/mlkem
MLKEM_NATIVE_SRC_DIR := $(COMMON_SRC_DIR)/externals/mlkem-native/mlkem

MLKEM_IFLAGS := -I$(MLKEM_SRC_DIR) -I$(MLKEM_NATIVE_SRC_DIR) \
	-DMLK_CONFIG_FILE='"$(abspath $(MLKEM_SRC_DIR)/mlkem_native_config.h)"'

BUILD_ROOT := build
OBJDIR := $(BUILD_ROOT)/$(CFG)/obj
BINDIR := $(BUILD_ROOT)/$(CFG)/bin
LIBDIR := $(BUILD_ROOT)/$(CFG)/lib

IFLAGS := \
	-I$(COMMON_INC_DIR) \
	-I$(COMMON_INC_CIPHERS_DIR) \
	-I$(ASCON_AEAD128_SRC_DIR) \
	-I. \
	-I..

CFLAGS_COMMON := -Wall -fPIC -MMD -MP $(IFLAGS)

CFLAGS_debug     := -O0 -g3 -DDEBUG
CFLAGS_release   := -O3 -DNDEBUG
CFLAGS_callgrind := -O0 -g3 -fno-omit-frame-pointer -fno-inline -DDEBUG

CFLAGS_CFG := $(CFLAGS_$(CFG))

LDLIBS_AES_CBC_SO               := -lcrypto
LDLIBS_AES_CTR_SO               := -lcrypto
LDLIBS_AES_GCM_SO               := -lcrypto
LDLIBS_AES_CCM_SO               := -lcrypto
LDLIBS_AES_XTS_SO               := -lcrypto
LDLIBS_ASCON_AEAD128_SO         := -lcrypto
LDLIBS_CHACHA20_POLY1305_SO     := -lcrypto
LDLIBS_BLOWFISH_ECB_SO          := -lcrypto
LDLIBS_RSA_OAEP_SO              := -lcrypto
LDLIBS_RSA_OAEP_AES_GCM_SO      := -lcrypto
LDLIBS_MLKEM_SO                 := -lcrypto

LDLIBS_RL_TOOL                  := -ldl

APPS := \
	test_cipher_provider \
	probe_cipher_provider \
	bench_cipher_provider

LIBS := \
	libaes_cbc_provider.so \
	libaes_ctr_provider.so \
	libaes_gcm_provider.so \
	libaes_ccm_provider.so \
	libaes_xts_provider.so \
	libascon_aead128_provider.so \
	libchacha20_poly1305_provider.so \
	libblowfish_ecb_provider.so \
	librsa_oaep_provider.so \
	librsa_oaep_aes_gcm_provider.so \
	libmlkem_provider.so

OBJS_test_cipher_provider := \
	$(OBJDIR)/test_cipher_provider.o \
	$(OBJDIR)/cipher_provider.o \
	$(OBJDIR)/dvco_padding.o

OBJS_probe_cipher_provider := \
	$(OBJDIR)/probe_cipher_provider.o \
	$(OBJDIR)/cipher_provider.o \
	$(OBJDIR)/dvco_padding.o

OBJS_bench_cipher_provider := \
	$(OBJDIR)/bench_cipher_provider.o \
	$(OBJDIR)/cipher_provider.o \
	$(OBJDIR)/dvco_padding.o

OBJS_libaes_cbc_provider := \
	$(OBJDIR)/aes_cbc_provider.o

OBJS_libaes_ctr_provider := \
	$(OBJDIR)/aes_ctr_provider.o

OBJS_libaes_gcm_provider := \
	$(OBJDIR)/aes_gcm_provider.o

OBJS_libaes_ccm_provider := \
	$(OBJDIR)/aes_ccm_provider.o

OBJS_libaes_xts_provider := \
	$(OBJDIR)/aes_xts_provider.o

OBJS_libascon_aead128_provider := \
	$(OBJDIR)/ascon_aead128_provider.o \
	$(OBJDIR)/ascon_aead128_aead.o \
	$(OBJDIR)/ascon_aead128_printstate.o

OBJS_libchacha20_poly1305_provider := \
	$(OBJDIR)/chacha20_poly1305_provider.o

OBJS_libblowfish_ecb_provider := \
	$(OBJDIR)/blowfish_ecb_provider.o

OBJS_librsa_oaep_provider := \
	$(OBJDIR)/rsa_oaep_provider.o

OBJS_librsa_oaep_aes_gcm_provider := \
	$(OBJDIR)/rsa_oaep_aes_gcm_provider.o

OBJS_libmlkem_provider := \
	$(OBJDIR)/mlkem_provider.o \
	$(OBJDIR)/mlkem_native_all.o \
	$(OBJDIR)/mlkem_randombytes.o

ALL_OBJS := \
	$(OBJS_test_cipher_provider) \
	$(OBJS_probe_cipher_provider) \
	$(OBJS_bench_cipher_provider) \
	$(OBJS_libaes_cbc_provider) \
	$(OBJS_libaes_ctr_provider) \
	$(OBJS_libaes_gcm_provider) \
	$(OBJS_libaes_ccm_provider) \
	$(OBJS_libaes_xts_provider) \
	$(OBJS_libascon_aead128_provider) \
	$(OBJS_libchacha20_poly1305_provider) \
	$(OBJS_libblowfish_ecb_provider) \
	$(OBJS_librsa_oaep_provider) \
	$(OBJS_librsa_oaep_aes_gcm_provider) \
	$(OBJS_libmlkem_provider)

ALL_DEPS := $(ALL_OBJS:.o=.d)

BIN_test_cipher_provider := $(BINDIR)/test_cipher_provider
BIN_probe_cipher_provider := $(BINDIR)/probe_cipher_provider
BIN_bench_cipher_provider := $(BINDIR)/bench_cipher_provider

SO_libaes_cbc_provider := $(LIBDIR)/libaes_cbc_provider.so
SO_libaes_ctr_provider := $(LIBDIR)/libaes_ctr_provider.so
SO_libaes_gcm_provider := $(LIBDIR)/libaes_gcm_provider.so
SO_libaes_ccm_provider := $(LIBDIR)/libaes_ccm_provider.so
SO_libaes_xts_provider := $(LIBDIR)/libaes_xts_provider.so
SO_libascon_aead128_provider := $(LIBDIR)/libascon_aead128_provider.so
SO_libchacha20_poly1305_provider := $(LIBDIR)/libchacha20_poly1305_provider.so
SO_libblowfish_ecb_provider := $(LIBDIR)/libblowfish_ecb_provider.so
SO_librsa_oaep_provider := $(LIBDIR)/librsa_oaep_provider.so
SO_librsa_oaep_aes_gcm_provider := $(LIBDIR)/librsa_oaep_aes_gcm_provider.so
SO_libmlkem_provider := $(LIBDIR)/libmlkem_provider.so

ALL_BINS := \
	$(BIN_test_cipher_provider) \
	$(BIN_probe_cipher_provider) \
	$(BIN_bench_cipher_provider)

ALL_LIBS := \
	$(SO_libaes_cbc_provider) \
	$(SO_libaes_ctr_provider) \
	$(SO_libaes_gcm_provider) \
	$(SO_libaes_ccm_provider) \
	$(SO_libaes_xts_provider) \
	$(SO_libascon_aead128_provider) \
	$(SO_libchacha20_poly1305_provider) \
	$(SO_libblowfish_ecb_provider) \
	$(SO_librsa_oaep_provider) \
	$(SO_librsa_oaep_aes_gcm_provider) \
	$(SO_libmlkem_provider)

.PHONY: all build_cfg debug release callgrind clean clean_debug clean_release clean_callgrind

all: release

build_cfg: $(ALL_LIBS) $(ALL_BINS)

debug:
	$(MAKE) CFG=debug build_cfg

release:
	$(MAKE) CFG=release build_cfg

callgrind:
	$(MAKE) CFG=callgrind build_cfg

$(OBJDIR)/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/%.o: $(TOOLS_SRC_DIR)/%.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/cipher_provider.o: $(COMMON_SRC_DIR)/cipher_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/aes_cbc_provider.o: $(COMMON_SRC_DIR)/aes_cbc_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/aes_ctr_provider.o: $(COMMON_SRC_DIR)/aes_ctr_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/aes_gcm_provider.o: $(COMMON_SRC_DIR)/aes_gcm_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/aes_ccm_provider.o: $(COMMON_SRC_DIR)/aes_ccm_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/aes_xts_provider.o: $(COMMON_SRC_DIR)/aes_xts_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/ascon_aead128_provider.o: $(COMMON_SRC_DIR)/ascon_aead128_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h $(ASCON_AEAD128_SRC_DIR)/crypto_aead.h $(ASCON_AEAD128_SRC_DIR)/api.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/ascon_aead128_aead.o: $(ASCON_AEAD128_SRC_DIR)/aead.c $(ASCON_AEAD128_SRC_DIR)/api.h $(ASCON_AEAD128_SRC_DIR)/ascon.h $(ASCON_AEAD128_SRC_DIR)/crypto_aead.h $(ASCON_AEAD128_SRC_DIR)/permutations.h $(ASCON_AEAD128_SRC_DIR)/printstate.h $(ASCON_AEAD128_SRC_DIR)/word.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/ascon_aead128_printstate.o: $(ASCON_AEAD128_SRC_DIR)/printstate.c $(ASCON_AEAD128_SRC_DIR)/printstate.h $(ASCON_AEAD128_SRC_DIR)/ascon.h $(ASCON_AEAD128_SRC_DIR)/word.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/chacha20_poly1305_provider.o: $(COMMON_SRC_DIR)/chacha20_poly1305_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/blowfish_ecb_provider.o: $(COMMON_SRC_DIR)/blowfish_ecb_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/rsa_oaep_provider.o: $(COMMON_SRC_DIR)/rsa_oaep_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/rsa_oaep_aes_gcm_provider.o: $(COMMON_SRC_DIR)/rsa_oaep_aes_gcm_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/mlkem_provider.o: $(COMMON_SRC_DIR)/mlkem_provider.c $(COMMON_INC_CIPHERS_DIR)/cipher_provider.h $(MLKEM_SRC_DIR)/mlkem_native_all.h $(MLKEM_SRC_DIR)/mlkem_native_config.h $(MLKEM_NATIVE_SRC_DIR)/mlkem_native.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) $(MLKEM_IFLAGS) -c $< -o $@

$(OBJDIR)/mlkem_native_all.o: $(MLKEM_SRC_DIR)/mlkem_native_all.c $(MLKEM_SRC_DIR)/mlkem_native_all.h $(MLKEM_SRC_DIR)/mlkem_native_config.h $(MLKEM_NATIVE_SRC_DIR)/mlkem_native.c $(MLKEM_NATIVE_SRC_DIR)/mlkem_native.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) $(MLKEM_IFLAGS) -c $< -o $@

$(OBJDIR)/mlkem_randombytes.o: $(MLKEM_SRC_DIR)/mlkem_randombytes.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(OBJDIR)/dvco_padding.o: $(PADDING_SRC_DIR)/dvco_padding.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS_CFG) -c $< -o $@

$(SO_libaes_cbc_provider): $(OBJS_libaes_cbc_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_AES_CBC_SO)

$(SO_libaes_ctr_provider): $(OBJS_libaes_ctr_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_AES_CTR_SO)

$(SO_libaes_gcm_provider): $(OBJS_libaes_gcm_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_AES_GCM_SO)

$(SO_libaes_ccm_provider): $(OBJS_libaes_ccm_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_AES_CCM_SO)

$(SO_libaes_xts_provider): $(OBJS_libaes_xts_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_AES_XTS_SO)

$(SO_libascon_aead128_provider): $(OBJS_libascon_aead128_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_ASCON_AEAD128_SO)

$(SO_libchacha20_poly1305_provider): $(OBJS_libchacha20_poly1305_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_CHACHA20_POLY1305_SO)

$(SO_libblowfish_ecb_provider): $(OBJS_libblowfish_ecb_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_BLOWFISH_ECB_SO)

$(SO_librsa_oaep_provider): $(OBJS_librsa_oaep_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_RSA_OAEP_SO)

$(SO_librsa_oaep_aes_gcm_provider): $(OBJS_librsa_oaep_aes_gcm_provider)
	@mkdir -p $(@D)
	$(CC) -shared -o $@ $^ $(LDLIBS_RSA_OAEP_AES_GCM_SO)

$(SO_libmlkem_provider): $(OBJS_libmlkem_provider)
	@mkdir -p $(@D)
	$(CC) -shared -Wl,--no-undefined -o $@ $^ $(LDLIBS_MLKEM_SO)

$(BIN_test_cipher_provider): $(OBJS_test_cipher_provider)
	@mkdir -p $(@D)
	$(CC) -o $@ $^ $(LDLIBS_RL_TOOL)

$(BIN_probe_cipher_provider): $(OBJS_probe_cipher_provider)
	@mkdir -p $(@D)
	$(CC) -o $@ $^ $(LDLIBS_RL_TOOL)

$(BIN_bench_cipher_provider): $(OBJS_bench_cipher_provider)
	@mkdir -p $(@D)
	$(CC) -o $@ $^ $(LDLIBS_RL_TOOL)

clean:
	$(RM) -r $(BUILD_ROOT)

clean_debug:
	$(RM) -r $(BUILD_ROOT)/debug

clean_release:
	$(RM) -r $(BUILD_ROOT)/release

clean_callgrind:
	$(RM) -r $(BUILD_ROOT)/callgrind

-include $(ALL_DEPS)
