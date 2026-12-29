// SPDX-License-Identifier: GPL-2.0-only
/*
 * seqlz compression algorithm, registered with the crypto API so that
 * zram (which selects compressors by crypto name on 6.1) can use it.
 *
 * The codec itself is by Martin Leitner-Ankerl, from
 * https://github.com/martinus/seqlz (GPL-2.0-only OR MIT); see
 * include/linux/seqlz.h. This wrapper is modelled on crypto/lz4.c and
 * fixes the level at SEQLZ_LEVEL_DEFAULT (2): the crypto compress API
 * has no level parameter, and zram passes whole 4 KiB pages.
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/crypto.h>
#include <linux/minmax.h>
#include <linux/prefetch.h>
#include <linux/seqlz.h>
#include <linux/slab.h>
#include <crypto/internal/scompress.h>

/* a page is one block of seqlz; the TB710FU build uses 4 KiB pages */
static_assert(PAGE_SIZE == SEQLZ_BLOCK_SIZE);

struct seqlz_ctx {
	void *wrkmem;
};

static void *seqlz_alloc_ctx(struct crypto_scomp *tfm)
{
	/*
	 * Compression and decompression share the work memory: zram
	 * holds the stream lock for either, and neither keeps anything
	 * in it from one page to the next.
	 */
	return kmalloc(max(SEQLZ_MEM_COMPRESS, SEQLZ_MEM_DECOMPRESS),
		       GFP_KERNEL);
}

static int seqlz_init(struct crypto_tfm *tfm)
{
	struct seqlz_ctx *ctx = crypto_tfm_ctx(tfm);

	ctx->wrkmem = seqlz_alloc_ctx(NULL);
	if (!ctx->wrkmem)
		return -ENOMEM;

	return 0;
}

static void seqlz_free_ctx(struct crypto_scomp *tfm, void *ctx)
{
	kfree(ctx);
}

static void seqlz_exit(struct crypto_tfm *tfm)
{
	struct seqlz_ctx *ctx = crypto_tfm_ctx(tfm);

	kfree(ctx->wrkmem);
}

static int __seqlz_compress(const u8 *src, unsigned int slen,
			    u8 *dst, unsigned int *dlen, void *ctx)
{
	int ret;

	if (slen != SEQLZ_BLOCK_SIZE)
		return -EINVAL;
	ret = seqlz_compress(src, dst, *dlen, ctx, SEQLZ_LEVEL_DEFAULT);
	if (ret < 0)
		return ret;
	*dlen = ret;
	return 0;
}

static int seqlz_scompress(struct crypto_scomp *tfm, const u8 *src,
			   unsigned int slen, u8 *dst, unsigned int *dlen,
			   void *ctx)
{
	return __seqlz_compress(src, slen, dst, dlen, ctx);
}

static int seqlz_compress_crypto(struct crypto_tfm *tfm, const u8 *src,
				 unsigned int slen, u8 *dst, unsigned int *dlen)
{
	struct seqlz_ctx *ctx = crypto_tfm_ctx(tfm);

	return __seqlz_compress(src, slen, dst, dlen, ctx->wrkmem);
}

static int __seqlz_decompress(const u8 *src, unsigned int slen,
			      u8 *dst, unsigned int *dlen, void *ctx)
{
	size_t i;

	if (*dlen < SEQLZ_BLOCK_SIZE)
		return -EINVAL;
	/*
	 * In a swap-in the compressed page is often no longer in the
	 * cache. Asking for its lines all at once lets the misses
	 * overlap (as upstream's zram backend does).
	 */
	for (i = 0; i < slen; i += L1_CACHE_BYTES)
		prefetch(src + i);
	if (seqlz_decompress(src, slen, dst, ctx))
		return -EINVAL;
	*dlen = SEQLZ_BLOCK_SIZE;
	return 0;
}

static int seqlz_sdecompress(struct crypto_scomp *tfm, const u8 *src,
			     unsigned int slen, u8 *dst, unsigned int *dlen,
			     void *ctx)
{
	return __seqlz_decompress(src, slen, dst, dlen, ctx);
}

static int seqlz_decompress_crypto(struct crypto_tfm *tfm, const u8 *src,
				   unsigned int slen, u8 *dst,
				   unsigned int *dlen)
{
	struct seqlz_ctx *ctx = crypto_tfm_ctx(tfm);

	return __seqlz_decompress(src, slen, dst, dlen, ctx->wrkmem);
}

static struct crypto_alg alg_seqlz = {
	.cra_name		= "seqlz",
	.cra_driver_name	= "seqlz-generic",
	.cra_flags		= CRYPTO_ALG_TYPE_COMPRESS,
	.cra_ctxsize		= sizeof(struct seqlz_ctx),
	.cra_module		= THIS_MODULE,
	.cra_init		= seqlz_init,
	.cra_exit		= seqlz_exit,
	.cra_u			= { .compress = {
	.coa_compress		= seqlz_compress_crypto,
	.coa_decompress		= seqlz_decompress_crypto } }
};

static struct scomp_alg scomp = {
	.alloc_ctx		= seqlz_alloc_ctx,
	.free_ctx		= seqlz_free_ctx,
	.compress		= seqlz_scompress,
	.decompress		= seqlz_sdecompress,
	.base			= {
		.cra_name	= "seqlz",
		.cra_driver_name = "seqlz-scomp",
		.cra_module	 = THIS_MODULE,
	}
};

static int __init seqlz_mod_init(void)
{
	int ret;

	ret = crypto_register_alg(&alg_seqlz);
	if (ret)
		return ret;

	ret = crypto_register_scomp(&scomp);
	if (ret) {
		crypto_unregister_alg(&alg_seqlz);
		return ret;
	}

	return ret;
}

static void __exit seqlz_mod_fini(void)
{
	crypto_unregister_alg(&alg_seqlz);
	crypto_unregister_scomp(&scomp);
}

subsys_initcall(seqlz_mod_init);
module_exit(seqlz_mod_fini);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Seqlz Compression Algorithm");
MODULE_ALIAS_CRYPTO("seqlz");
