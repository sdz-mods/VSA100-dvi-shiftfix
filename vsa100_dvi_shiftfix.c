#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    PATCH_NONE,
    PATCH_STORE_IMMEDIATE,
    PATCH_STORE_REGISTER,
    PATCH_STORE_REGISTER_X64
} PatchKind;

typedef struct {
    PatchKind kind;
    size_t offset;
    size_t length;
    size_t matches;
    int already_patched;
} Match;

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static int read_file(const char *path, uint8_t **data, size_t *size)
{
    FILE *file;
    long length;

    file = fopen(path, "rb");
    if (!file) {
        fprintf(stderr, "Cannot open %s: %s\n", path, strerror(errno));
        return 0;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 ||
        fseek(file, 0, SEEK_SET) != 0) {
        fprintf(stderr, "Cannot determine the size of %s\n", path);
        fclose(file);
        return 0;
    }
    *data = (uint8_t *)malloc((size_t)length);
    if (!*data) {
        fprintf(stderr, "Out of memory\n");
        fclose(file);
        return 0;
    }
    if (fread(*data, 1, (size_t)length, file) != (size_t)length) {
        fprintf(stderr, "Cannot read %s\n", path);
        free(*data);
        fclose(file);
        return 0;
    }
    fclose(file);
    *size = (size_t)length;
    return 1;
}

static int write_file(const char *path, const uint8_t *data, size_t size)
{
    FILE *file = fopen(path, "wb");
    int ok;

    if (!file) {
        fprintf(stderr, "Cannot create %s: %s\n", path, strerror(errno));
        return 0;
    }
    ok = fwrite(data, 1, size, file) == size;
    if (fclose(file) != 0)
        ok = 0;
    if (!ok)
        fprintf(stderr, "Cannot write %s\n", path);
    return ok;
}

static int file_exists(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return 0;
    fclose(file);
    return 1;
}

static int contains_ascii_marker(const uint8_t *data, size_t size,
                                 const char *marker)
{
    size_t i, j, length = strlen(marker);

    for (i = 0; i + length <= size; ++i) {
        for (j = 0; j < length; ++j) {
            uint8_t a = data[i + j];
            uint8_t b = (uint8_t)marker[j];
            if (a >= 'A' && a <= 'Z')
                a = (uint8_t)(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z')
                b = (uint8_t)(b + ('a' - 'A'));
            if (a != b)
                break;
        }
        if (j == length)
            return 1;
    }
    return 0;
}

static int pe_header(const uint8_t *data, size_t size, size_t *pe)
{
    uint32_t offset;

    if (size < 0x40 || data[0] != 'M' || data[1] != 'Z')
        return 0;
    offset = get_u32(data + 0x3c);
    if ((size_t)offset + 24 > size ||
        memcmp(data + offset, "PE\0\0", 4) != 0)
        return 0;
    *pe = (size_t)offset;
    return 1;
}

static int is_executable_offset(const uint8_t *data, size_t size,
                                size_t offset)
{
    size_t pe, sections, optional_size, table, i;

    if (!pe_header(data, size, &pe))
        return 0;
    sections = get_u16(data + pe + 6);
    optional_size = get_u16(data + pe + 20);
    table = pe + 24 + optional_size;
    if (table + sections * 40 > size)
        return 0;
    for (i = 0; i < sections; ++i) {
        const uint8_t *section = data + table + i * 40;
        size_t raw_size = get_u32(section + 16);
        size_t raw_offset = get_u32(section + 20);
        uint32_t flags = get_u32(section + 36);
        if ((flags & 0x20000000UL) != 0 && offset >= raw_offset &&
            offset - raw_offset < raw_size)
            return 1;
    }
    return 0;
}

static int all_nops(const uint8_t *p, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i)
        if (p[i] != 0x90)
            return 0;
    return 1;
}

static int lfb_store(const uint8_t *data, size_t size, size_t offset,
                     int modrm)
{
    return offset + 7 <= size && data[offset] == 0xc7 &&
           (modrm < 0 || data[offset + 1] == (uint8_t)modrm) &&
           data[offset + 2] == 0x0c && data[offset + 3] == 0xff &&
           data[offset + 4] == 0x3f && data[offset + 5] == 0x00 &&
           data[offset + 6] == 0x00;
}

static int immediate_context(const uint8_t *data, size_t size, size_t offset,
                             int patched)
{
    size_t next = offset + 7;
    int modrm = patched ? -1 : data[offset + 1];

    /* Some builds save one or more registers between these two stores. */
    while (next < size && next < offset + 11 &&
           data[next] >= 0x50 && data[next] <= 0x57)
        ++next;
    return lfb_store(data, size, next, modrm);
}

static void add_match(Match *match, PatchKind kind, size_t offset,
                      size_t length, int already_patched)
{
    ++match->matches;
    match->kind = kind;
    match->offset = offset;
    match->length = length;
    match->already_patched = already_patched;
}

static void find_matches(const uint8_t *data, size_t size, Match *match)
{
    size_t i;

    memset(match, 0, sizeof(*match));
    for (i = 0; i + 18 <= size; ++i) {
        int direct = data[i] == 0xc7 &&
                     (data[i + 1] & 0xf8) == 0x40 &&
                     data[i + 2] == 0x10 &&
                     data[i + 3] == 0 && data[i + 4] == 0 &&
                     data[i + 5] == 0 && data[i + 6] == 0;
        int patched_direct = all_nops(data + i, 7);

        if ((direct || patched_direct) &&
            immediate_context(data, size, i, patched_direct) &&
            is_executable_offset(data, size, i)) {
            add_match(match, PATCH_STORE_IMMEDIATE, i, 7,
                      patched_direct);
            i += 6;
            continue;
        }

        if (i >= 2 && data[i - 2] == 0x33 && data[i - 1] == 0xff &&
            ((data[i] == 0x89 && data[i + 1] == 0x79 &&
              data[i + 2] == 0x10) || all_nops(data + i, 3)) &&
            lfb_store(data, size, i + 3, 0x41) &&
            is_executable_offset(data, size, i)) {
            add_match(match, PATCH_STORE_REGISTER, i, 3,
                      all_nops(data + i, 3));
            i += 2;
            continue;
        }

        if (i >= 3 && data[i - 3] == 0x8b && data[i - 2] == 0x43 &&
            data[i - 1] == 0x5c &&
            ((data[i] == 0x89 && data[i + 1] == 0x73 &&
              data[i + 2] == 0x10) || all_nops(data + i, 3)) &&
            data[i + 3] == 0x25 && data[i + 4] == 0xfb &&
            data[i + 5] == 0x16 && data[i + 6] == 0x1c &&
            data[i + 7] == 0xfd && lfb_store(data, size, i + 8, 0x43) &&
            is_executable_offset(data, size, i)) {
            add_match(match, PATCH_STORE_REGISTER_X64, i, 3,
                      all_nops(data + i, 3));
            i += 2;
        }
    }
}

static const char *patch_name(PatchKind kind)
{
    switch (kind) {
    case PATCH_STORE_IMMEDIATE:
        return "3dfx NT miniport (32-bit store-immediate)";
    case PATCH_STORE_REGISTER:
        return "3dfx NT miniport (32-bit store-register)";
    case PATCH_STORE_REGISTER_X64:
        return "SFFT NT miniport (64-bit store-register)";
    default:
        return "unknown";
    }
}

static int pe_checksum_offset(const uint8_t *data, size_t size,
                              size_t *checksum_offset)
{
    size_t pe;
    uint16_t magic;

    if (!pe_header(data, size, &pe) || pe + 24 + 68 > size)
        return 0;
    magic = get_u16(data + pe + 24);
    if (magic != 0x10b && magic != 0x20b)
        return 0;
    *checksum_offset = pe + 24 + 64;
    return 1;
}

static uint32_t update_pe_checksum(uint8_t *data, size_t size)
{
    size_t checksum_offset, i;
    uint64_t sum = 0;

    if (!pe_checksum_offset(data, size, &checksum_offset))
        return 0;
    put_u32(data + checksum_offset, 0);
    for (i = 0; i + 1 < size; i += 2) {
        sum += get_u16(data + i);
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    if (size & 1)
        sum += data[size - 1];
    sum = (sum & 0xffffU) + (sum >> 16);
    sum = (sum & 0xffffU) + (sum >> 16);
    sum += size;
    put_u32(data + checksum_offset, (uint32_t)sum);
    return (uint32_t)sum;
}

static char *append_suffix(const char *path, const char *suffix)
{
    size_t length = strlen(path) + strlen(suffix) + 1;
    char *result = (char *)malloc(length);
    if (result)
        sprintf(result, "%s%s", path, suffix);
    return result;
}

static void usage(const char *program)
{
    fprintf(stderr,
        "Usage:\n"
        "  %s [--force] --check DRIVER\n"
        "  %s [--force] DRIVER\n"
        "  %s [--force] DRIVER OUTPUT\n"
        "  %s [--force] --in-place DRIVER\n\n"
        "The default patches DRIVER in place after creating DRIVER.bak.\n"
        "An explicit OUTPUT leaves DRIVER untouched.\n",
        program, program, program, program);
}

int main(int argc, char **argv)
{
    const char *input = NULL, *output = NULL;
    char *backup = NULL;
    uint8_t *data = NULL, *original = NULL;
    size_t size = 0;
    Match match;
    int check_only = 0, force = 0, in_place = 0;
    int i;
    uint32_t checksum;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--check") == 0)
            check_only = 1;
        else if (strcmp(argv[i], "--force") == 0)
            force = 1;
        else if (strcmp(argv[i], "--in-place") == 0)
            in_place = 1;
        else if (strcmp(argv[i], "--help") == 0 ||
                 strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        } else if (!input)
            input = argv[i];
        else if (!output)
            output = argv[i];
        else {
            usage(argv[0]);
            return 2;
        }
    }
    if (!input || (check_only && output) || (in_place && output)) {
        usage(argv[0]);
        return 2;
    }
    if (!check_only && !output) {
        in_place = 1;
        output = input;
    }

    if (!read_file(input, &data, &size))
        return 1;
    if (!contains_ascii_marker(data, size, "3dfx") && !force) {
        fprintf(stderr,
                "Not a recognized 3dfx driver image. Use --force only for "
                "an otherwise verified VSA-100 miniport.\n");
        free(data);
        return 3;
    }
    find_matches(data, size, &match);
    if (match.matches == 0) {
        fprintf(stderr,
                "No affected VSA-100 NT digital-blanking signature found.\n");
        free(data);
        return 3;
    }
    if (match.matches != 1) {
        fprintf(stderr, "Refusing ambiguous driver: found %lu signatures.\n",
                (unsigned long)match.matches);
        free(data);
        return 3;
    }

    printf("Driver: %s\n", patch_name(match.kind));
    printf("Signature offset: 0x%lX\n", (unsigned long)match.offset);
    printf("State: %s\n",
           match.already_patched ? "already patched" : "patchable");
    if (check_only || match.already_patched) {
        free(data);
        return 0;
    }

    if (in_place) {
        backup = append_suffix(input, ".bak");
        if (!backup) {
            fprintf(stderr, "Out of memory\n");
            free(data);
            return 1;
        }
        if (file_exists(backup)) {
            fprintf(stderr, "Refusing to overwrite existing backup %s\n",
                    backup);
            free(backup);
            free(data);
            return 1;
        }
        original = (uint8_t *)malloc(size);
        if (!original) {
            fprintf(stderr, "Out of memory\n");
            free(backup);
            free(data);
            return 1;
        }
        memcpy(original, data, size);
        if (!write_file(backup, original, size)) {
            free(original);
            free(backup);
            free(data);
            return 1;
        }
        printf("Backup: %s\n", backup);
    } else if (file_exists(output)) {
        fprintf(stderr, "Refusing to overwrite existing output %s\n", output);
        free(data);
        return 1;
    }

    memset(data + match.offset, 0x90, match.length);
    checksum = update_pe_checksum(data, size);
    if (checksum)
        printf("PE checksum: 0x%08lX\n", (unsigned long)checksum);
    if (!write_file(output, data, size)) {
        free(original);
        free(backup);
        free(data);
        return 1;
    }
    printf("Patched driver: %s\n", output);

    free(original);
    free(backup);
    free(data);
    return 0;
}
