CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -Iinclude

NASM ?= nasm
ifeq ($(OS),Windows_NT)
    # Check if nasm is in path, otherwise fallback to local AppData path
    NASM_DETECT := $(shell where nasm 2>nul)
    ifeq ($(NASM_DETECT),)
        NASM := C:/Users/Rishabh_Joshi/AppData/Local/bin/NASM/nasm.exe
    endif
endif

NASMFLAGS = -f win64

ASM_SRCS = asm/packet_parser.asm asm/checksum.asm asm/anomaly_mask.asm asm/profiler.asm
ASM_OBJS = $(ASM_SRCS:.asm=.obj)

C_SRCS = src/benchmark.c src/detector.c src/simulator.c src/capture.c src/pcap_writer.c
C_OBJS = $(C_SRCS:.c=.o)

MAIN_SRC = src/main.c
MAIN_OBJ = src/main.o

TEST_SRC = tests/test_asm_core.c
TEST_OBJ = tests/test_asm_core.o

TARGET_ENGINE = netshield_engine.exe
TARGET_TEST = test_asm_core.exe

ifeq ($(USE_NPCAP),1)
    CFLAGS += -DUSE_NPCAP
    LDFLAGS += -lwpcap -lPacket -lws2_32
else
    LDFLAGS += -lws2_32
endif

.PHONY: all clean test

all: $(TARGET_ENGINE) $(TARGET_TEST)

%.obj: %.asm
	$(NASM) $(NASMFLAGS) $< -o $@

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET_ENGINE): $(MAIN_OBJ) $(C_OBJS) $(ASM_OBJS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(TARGET_TEST): $(TEST_OBJ) src/benchmark.o $(ASM_OBJS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

test: $(TARGET_TEST)
	./$(TARGET_TEST)

clean:
	rm -f $(ASM_OBJS) $(C_OBJS) $(MAIN_OBJ) $(TEST_OBJ) $(TARGET_ENGINE) $(TARGET_TEST)
