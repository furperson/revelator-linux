// SPDX-License-Identifier: GPL-2.0-only
#include <kunit/test.h>
#include <linux/mm.h>
#include <linux/pgtable.h>

#include "../revelator_hash.h"

static void revelator_hash_vectors(struct kunit *test)
{
	/* Golden hash values from REVELATOR_ABI_V1.md (Abseil 20260817.0). */
	static const struct {
		u64 key, id, secret;
		u64 hashes[6];
	} vectors[] = {
		{ 0, 0, 0,
		  { 0x06b61520a4800162ULL, 0xd8b976a7c6e21e04ULL,
		    0xb0c4450ca4e4f842ULL, 0xf9053285511ef33bULL,
		    0x023a6bd761b22d88ULL, 0x1af115367a14b0daULL } },
		{ 0x10000000, 1, 2,
		  { 0x5b4ef3d9f6cb63fdULL, 0x9b7d1453c8d0711aULL,
		    0x32615fd6de46db91ULL, 0x43d30c7c5d60d28eULL,
		    0x5b45eda87bbd3d5bULL, 0x3d3329acd7b2912fULL } },
		{ 0x80000, 1, 2,
		  { 0xe258a957ab5c7ffbULL, 0x0d16d7949ea22ad2ULL,
		    0xcbd601717a3ed867ULL, 0x95758c2670dd129dULL,
		    0x741f68dc9f110b4bULL, 0x6e28e0536a77bf45ULL } },
		{ 0x80001, 1, 2,
		  { 0x0e9a22ffb3225002ULL, 0x52d748d6fcab125fULL,
		    0x29bbc853a00f32b8ULL, 0x9afbeccc76768380ULL,
		    0x6c8e748804bdcd82ULL, 0x9943c720762f9dffULL } },
		{ 0xfffffffff, 0x123456789abcdef0ULL, 0xfedcba9876543210ULL,
		  { 0xa0888cfc71c78784ULL, 0xdff18462edf3afffULL,
		    0x69f81059d3c96787ULL, 0x3263c4f20b134173ULL,
		    0x9e43dd8a6ec4c74dULL, 0x9c517ef4010221e2ULL } },
		{ 0x7ffffff, 0x123456789abcdef0ULL, 0xfedcba9876543210ULL,
		  { 0x6672ceec955ab347ULL, 0x308558bf2437f9bfULL,
		    0x26aae7943f162d18ULL, 0xbb7198a8ce893077ULL,
		    0xa8c78813ffa9ebffULL, 0xf465cc8554d17cf9ULL } },
	};

	for (size_t i = 0; i < ARRAY_SIZE(vectors); i++) {
		u64 base = revelator_hash_base(vectors[i].key, vectors[i].id,
					       vectors[i].secret);

		for (unsigned int j = 0; j < ARRAY_SIZE(vectors[i].hashes); j++) {
			u64 hash = revelator_hash_seed(base, j + 1);
			u64 expected = vectors[i].hashes[j];
			unsigned long pfn = 0x80000 + (expected & 0x7ffff);

			KUNIT_EXPECT_EQ_MSG(test, hash, expected,
					    "vector %zu, seed %u", i, j + 1);
			KUNIT_EXPECT_EQ(test, revelator_pfn(hash), pfn);
		}
	}
}

static unsigned long candidate_pa(unsigned long va, bool table, u64 id,
				  u64 secret, unsigned int seed)
{
	u64 base = revelator_hash_base(revelator_key(va, table), id, secret);
	unsigned long pfn = revelator_pfn(revelator_hash_seed(base, seed));
	unsigned long offset;

	if (table)
		offset = (revelator_vpn(va) & (PTRS_PER_PTE - 1)) * sizeof(pte_t);
	else
		offset = offset_in_page(va);
	return PFN_PHYS(pfn) + offset;
}

static void revelator_sv48_addresses(struct kunit *test)
{
	/* Sv48 address vectors from REVELATOR_ABI_V1.md. */
	static const struct {
		unsigned long va;
		u64 id, secret, vpn;
		unsigned long data[3], pte;
	} vectors[] = {
		{ 0x0000010000000000UL, 1, 2, 0x10000000,
		  { 0xb63fd000, 0x8711a000, 0xedb91000 }, 0xc7ffb000 },
		{ 0x0000010000000fffUL, 1, 2, 0x10000000,
		  { 0xb63fdfff, 0x8711afff, 0xedb91fff }, 0xc7ffb000 },
		{ 0x00000100001fffffUL, 1, 2, 0x100001ff,
		  { 0xa0345fff, 0xfe011fff, 0xcfcadfff }, 0xc7ffbff8 },
		{ 0x0000010000200000UL, 1, 2, 0x10000200,
		  { 0xc7ef7000, 0xb2b89000, 0x86071000 }, 0xa5002000 },
		{ 0xffff800000000000UL, 0x123456789abcdef0ULL,
		  0xfedcba9876543210ULL, 0x800000000,
		  { 0xd3b20000, 0xf5d5b000, 0xf348e000 }, 0x809ba000 },
		{ 0xffffffffffffffffUL, 0x123456789abcdef0ULL,
		  0xfedcba9876543210ULL, 0xfffffffff,
		  { 0xf8784fff, 0xbaffffff, 0x96787fff }, 0xab347ff8 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(vectors); i++) {
		unsigned long va = vectors[i].va;
		u64 id = vectors[i].id;
		u64 secret = vectors[i].secret;

		KUNIT_EXPECT_EQ(test, revelator_vpn(va), vectors[i].vpn);
		KUNIT_EXPECT_EQ(test, revelator_key(va, true),
				vectors[i].vpn >> 9);
		for (unsigned int j = 0; j < ARRAY_SIZE(vectors[i].data); j++)
			KUNIT_EXPECT_EQ(test, candidate_pa(va, false, id, secret,
							   j + 1),
					vectors[i].data[j]);
		KUNIT_EXPECT_EQ(test, candidate_pa(va, true, id, secret, 1),
				vectors[i].pte);
	}
}

static struct kunit_case revelator_hash_cases[] = {
	KUNIT_CASE(revelator_hash_vectors),
	KUNIT_CASE(revelator_sv48_addresses),
	{ }
};

static struct kunit_suite revelator_hash_suite = {
	.name = "revelator_hash",
	.test_cases = revelator_hash_cases,
};
kunit_test_suite(revelator_hash_suite);

MODULE_LICENSE("GPL");
