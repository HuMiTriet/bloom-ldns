/*
 * ldns-compare-zones compares two zone files but count only what is relevant for RRR paper
 *
 * Written by Triet Huynh in 2026
 *
 * See the file LICENSE for the license
 */

#include "config.h"
#include "ldns/dname.h"
#include "ldns/rr.h"
#include "ldns/util.h"
#include "ldns/zone.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdarg.h>
#include <time.h>
#include <inttypes.h>

#include <ldns/ldns.h>

#include <errno.h>

#define OP_INS '+'
#define OP_DEL '-'
#define OP_CHG '~'
#define OP_EQ '='

static void
usage(char* prog)
{
  printf("Usage: %s [-h] [-v] "
         "<zonefile1> <zonefile2>\n",
         prog);

  printf("       -h - show usage and exit\n");
  printf("       -v - show the version and exit\n");
}

static bool same_owner(const ldns_rr* a, const ldns_rr* b)
{
  return ldns_rr_get_class(a) == ldns_rr_get_class(b) && ldns_dname_compare(ldns_rr_owner(a), ldns_rr_owner(b)) == 0;
}

struct rrset_rrsig
{
  ldns_rr_list* rrset;
  ldns_rr_list* rrsigs;
};
typedef struct rrset_rrsig rrset_rrsig;

/* type an RR is grouped under: the covered type for an RRSIG, its own type otherwise */
static ldns_rr_type rrset_type(const ldns_rr* rr)
{
  if (ldns_rr_get_type(rr) == LDNS_RR_TYPE_RRSIG) {
    return ldns_rdf2rr_type(ldns_rr_rrsig_typecovered(rr));
  }
  return ldns_rr_get_type(rr);
}

/* order by owner, class, then covered type; used for the sort and the zone merge */
static int rrset_key_compare(const ldns_rr* a, const ldns_rr* b)
{
  int r = ldns_dname_compare(ldns_rr_owner(a), ldns_rr_owner(b));
  if (r != 0) {
    return r;
  }
  if (ldns_rr_get_class(a) != ldns_rr_get_class(b)) {
    return ldns_rr_get_class(a) < ldns_rr_get_class(b) ? -1 : 1;
  }
  if (rrset_type(a) != rrset_type(b)) {
    return rrset_type(a) < rrset_type(b) ? -1 : 1;
  }
  return 0;
}

/* qsort comparator: RRset first, then its RRSIGs, each in canonical rdata order */
static int rr_sort_compare(const void* a, const void* b)
{
  const ldns_rr* x = *(ldns_rr* const*)a;
  const ldns_rr* y = *(ldns_rr* const*)b;
  int r = rrset_key_compare(x, y);

  if (r != 0) {
    return r;
  }

  int x_sig = ldns_rr_get_type(x) == LDNS_RR_TYPE_RRSIG;
  int y_sig = ldns_rr_get_type(y) == LDNS_RR_TYPE_RRSIG;
  if (x_sig != y_sig) {
    return x_sig - y_sig;
  }
  return ldns_rr_compare(x, y);
}

/* sort so each RRset is directly followed by the RRSIGs covering it */
static void sort_zone_rrset_rrsig(ldns_rr_list* rrl)
{
  size_t n = ldns_rr_list_rr_count(rrl), k;
  ldns_rr** rrs;

  if (n == 0) {
    return;
  }
  rrs = LDNS_XMALLOC(ldns_rr*, n);
  if (!rrs) {
    fprintf(stderr, "Out of memory\n");
    exit(EXIT_FAILURE);
  }
  for (k = 0; k < n; k++) {
    rrs[k] = ldns_rr_list_rr(rrl, k);
  }
  qsort(rrs, n, sizeof(*rrs), rr_sort_compare);
  for (k = 0; k < n; k++) {
    ldns_rr_list_set_rr(rrl, rrs[k], k); /* only swaps pointers, frees nothing */
  }
  LDNS_FREE(rrs);
}

/* RRset at zone_rrs[*cur_idx] and the RRSIGs covering it; *cur_idx ends just past both.
 * Needs the sort_zone_rrset_rrsig() order. Lists are shallow: free with ldns_rr_list_free. */
static rrset_rrsig get_rrset_rrsig(const ldns_rr_list* zone_rrs, size_t* cur_idx)
{
  ldns_rr* first_rr = ldns_rr_list_rr(zone_rrs, *cur_idx);
  rrset_rrsig res;

  res.rrset = ldns_rr_list_new();
  res.rrsigs = ldns_rr_list_new();

  for (; *cur_idx < ldns_rr_list_rr_count(zone_rrs); (*cur_idx)++) {
    ldns_rr* rr = ldns_rr_list_rr(zone_rrs, *cur_idx);

    if (!same_owner(first_rr, rr) || rrset_type(rr) != rrset_type(first_rr)) {
      break;
    }
    if (ldns_rr_get_type(rr) == LDNS_RR_TYPE_RRSIG) {
      ldns_rr_list_push_rr(res.rrsigs, rr);
    }
    else {
      ldns_rr_list_push_rr(res.rrset, rr);
    }
  }
  return res;
}

int main(int argc, char** argv)
{
  char *fn1, *fn2;
  FILE *fp1, *fp2;
  ldns_zone *z1, *z2;
  ldns_status s;
  size_t i, j;
  ldns_rr_list *rrl1, *rrl2;
  int line_nr1 = 0, line_nr2 = 0;
  size_t rrc1, rrc2;
  size_t num_rrsigs_del = 0, num_rrsigs_chg = 0, num_unsigned_rrset_del = 0, num_unsigned_rrset_chg = 0;
  int c;

  while ((c = getopt(argc, argv, "hv")) != -1) {
    switch (c) {
    case 'h':
      usage(argv[0]);
      exit(EXIT_SUCCESS);
      break;
    case 'v':
      printf("%s version %s (ldns version %s)\n",
             argv[0],
             LDNS_VERSION,
             ldns_version());
      exit(EXIT_SUCCESS);
      break;
    default:
      usage(argv[0]);
      exit(EXIT_FAILURE);
    }
  }

  argc -= optind;
  argv += optind;

  if (argc != 2) {
    argv -= optind;
    usage(argv[0]);
    exit(EXIT_FAILURE);
  }
  fn1 = argv[0];
  fp1 = fopen(fn1, "r");
  if (!fp1) {
    fprintf(stderr, "Unable to open %s: %s\n", fn1, strerror(errno));
    exit(EXIT_FAILURE);
  }
  /* Read first zone */
  s = ldns_zone_new_frm_fp_l(&z1, fp1, NULL, 0,
                             LDNS_RR_CLASS_IN, &line_nr1);
  if (s != LDNS_STATUS_OK) {
    fclose(fp1);
    fprintf(stderr, "%s: %s at line %d\n",
            fn1,
            ldns_get_errorstr_by_id(s),
            line_nr1);
    exit(EXIT_FAILURE);
  }
  fclose(fp1);

  fn2 = argv[1];
  fp2 = fopen(fn2, "r");
  if (!fp2) {
    fprintf(stderr, "Unable to open %s: %s\n", fn2, strerror(errno));
    exit(EXIT_FAILURE);
  }
  /* Read second zone */
  s = ldns_zone_new_frm_fp_l(&z2, fp2, NULL, 0,
                             LDNS_RR_CLASS_IN, &line_nr2);
  if (s != LDNS_STATUS_OK) {
    ldns_zone_deep_free(z1);
    fclose(fp2);
    fprintf(stderr, "%s: %s at line %d\n",
            fn2,
            ldns_get_errorstr_by_id(s),
            line_nr2);
    exit(EXIT_FAILURE);
  }
  fclose(fp2);

  ldns_rr* z1_soa = ldns_zone_soa(z1);
  ldns_rr* z2_soa = ldns_zone_soa(z2);

  if (!z1_soa || !z2_soa) {
    fprintf(stderr, "%s: no SOA record found\n", z1_soa ? fn2 : fn1);
    ldns_zone_deep_free(z2);
    ldns_zone_deep_free(z1);
    exit(EXIT_FAILURE);
  }

  uint32_t z1_soa_serial = ldns_rdf2native_int32(ldns_rr_rdf(z1_soa, 2));
  uint32_t z2_soa_serial = ldns_rdf2native_int32(ldns_rr_rdf(z2_soa, 2));

  if (z1_soa_serial > z2_soa_serial) {
    fprintf(stderr, "The first zone file has a larger serial number than the second. The second zone file should be the day after the first zone file capture day.\n");
    ldns_zone_deep_free(z2);
    ldns_zone_deep_free(z1);
    exit(EXIT_FAILURE);
  }

  if (ldns_rr_compare(z1_soa, z2_soa) == 0) {
    printf("0,0,0,0,0\n");
    ldns_zone_deep_free(z2);
    ldns_zone_deep_free(z1);
    exit(EXIT_SUCCESS);
  }

  rrl1 = ldns_zone_rrs(z1);
  ldns_rr_list* wsoa = ldns_rr_list_new();
  ldns_rr_list_push_rr(wsoa, z1_soa);
  ldns_rr_list_cat(wsoa, rrl1);
  rrl1 = wsoa;
  rrc1 = ldns_rr_list_rr_count(rrl1);

  rrl2 = ldns_zone_rrs(z2);
  wsoa = ldns_rr_list_new();
  ldns_rr_list_push_rr(wsoa, z2_soa);
  ldns_rr_list_cat(wsoa, rrl2);
  rrl2 = wsoa;
  rrc2 = ldns_rr_list_rr_count(rrl2);

  ldns_rr2canonical(ldns_zone_soa(z1));
  for (i = 0; i < ldns_rr_list_rr_count(ldns_zone_rrs(z1)); i++) {
    ldns_rr2canonical(ldns_rr_list_rr(ldns_zone_rrs(z1), i));
  }
  sort_zone_rrset_rrsig(rrl1);
  ldns_rr2canonical(ldns_zone_soa(z2));
  for (i = 0; i < ldns_rr_list_rr_count(ldns_zone_rrs(z2)); i++) {
    ldns_rr2canonical(ldns_rr_list_rr(ldns_zone_rrs(z2), i));
  }
  sort_zone_rrset_rrsig(rrl2);

  for (i = 0, j = 0; i < rrc1 || j < rrc2;) {
    rrset_rrsig z1_rrset_rrsig = {NULL, NULL}, z2_rrset_rrsig = {NULL, NULL};

    int rrset_key_cmp;
    if (i >= rrc1) { // reached the end of zone 1: the rest of zone 2 is additions
      rrset_key_cmp = 1;
    }
    else if (j >= rrc2) { // reached the end of zone 2: the rest of zone 1 is deletions
      rrset_key_cmp = -1;
    }
    else {
      rrset_key_cmp = rrset_key_compare(ldns_rr_list_rr(rrl1, i), ldns_rr_list_rr(rrl2, j));
    }

    // only advance the zone(s) holding the smaller key, so the other side stays aligned
    if (rrset_key_cmp <= 0) {
      z1_rrset_rrsig = get_rrset_rrsig(rrl1, &i);
    }
    if (rrset_key_cmp >= 0) {
      z2_rrset_rrsig = get_rrset_rrsig(rrl2, &j);
    }

    if (rrset_key_cmp == 0) { // rrset key are equal but are their RRs' RDATA also equal?
      int rr_data_cmp = ldns_rr_list_compare(z1_rrset_rrsig.rrset, z2_rrset_rrsig.rrset);

      if (rr_data_cmp == 0) { // no change
        // do nothing
      }
      else { // some RR in any of the RRset changed
        // rrsigs is always allocated by get_rrset_rrsig(); "unsigned" means it is empty
        if (ldns_rr_list_rr_count(z1_rrset_rrsig.rrsigs) > 0) {
          num_rrsigs_chg += ldns_rr_list_rr_count(z1_rrset_rrsig.rrsigs);
        }
        else {
          num_unsigned_rrset_chg++;
        }
      }
    }
    else if (rrset_key_cmp < 0) { // rrset key from zone got deleted
      if (ldns_rr_list_rr_count(z1_rrset_rrsig.rrsigs) > 0) {
        num_rrsigs_del += ldns_rr_list_rr_count(z1_rrset_rrsig.rrsigs);
      }
      else {
        num_unsigned_rrset_del++;
      }
    }
    else if (rrset_key_cmp > 0) { // new RRset added to zone
      // don't care for RRR
    }

    ldns_rr_list_free(z1_rrset_rrsig.rrset);
    ldns_rr_list_free(z1_rrset_rrsig.rrsigs);
    ldns_rr_list_free(z2_rrset_rrsig.rrset);
    ldns_rr_list_free(z2_rrset_rrsig.rrsigs);
  }

  uint32_t serial_diff = z2_soa_serial - z1_soa_serial;
  printf("%u,%u,%u,%u,%u\n",
         (unsigned int)serial_diff,
         (unsigned int)num_rrsigs_del,
         (unsigned int)num_rrsigs_chg,
         (unsigned int)num_unsigned_rrset_del,
         (unsigned int)num_unsigned_rrset_chg);

  ldns_rr_list_free(rrl1);
  ldns_rr_list_free(rrl2);
  ldns_zone_deep_free(z2);
  ldns_zone_deep_free(z1);

  exit(EXIT_SUCCESS);
}
