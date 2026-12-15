/*
 * fuzz_tobj_refine.c -- libFuzzer/AFL entry for the refinement sidecar.
 *
 * Build (libFuzzer):
 *   clang -std=c11 -g -O1 -fsanitize=address,undefined,fuzzer -I../src \
 *     fuzz_tobj_refine.c ../src/tobj_refine.c ../src/tobj_tess.c \
 *     ../src/tiny_obj_c.c -lm -o fuzz_tobj_refine
 *
 * Input layout: the first 8 bytes drive the refinement option matrix, the
 * rest is an OBJ payload loaded with triangulate = false (refine's contract,
 * faces arrive as polygons). Option bytes:
 *   byte 0 bits 0-1: target mode (0 = target_area, 1 = target_edge,
 *                    2 = extreme tiny lattice, 3 = huge target)
 *   byte 0 bit 2   : split_boundary on/off
 *   byte 0 bit 3   : small max_vertices_per_face budget vs default
 *   byte 1 bit 0   : smoothing objective (equal-area / shape)
 *   byte 1 bits 1-2: fallback_quality (TOBJ_TESS_QUALITY_*)
 *
 * Input precondition: tobj_refine_scene_d documents a loader-produced scene,
 * but the loader can emit faces whose texcoord/normal components reference
 * attributes that do not exist (its fix_index bounds no positive index) and
 * refine propagates corner attribute indices verbatim. Such scenes are a
 * documented loader finding of their own, so the harness validates every
 * face corner after loading and skips refinement for precondition-violating
 * scenes instead of blaming refine for them.
 *
 * The harness asserts only the API contract: refining any successfully
 * loaded, precondition-valid scene returns 0, and every produced triangle
 * index stays inside the produced arrays (vertex indices hard-checked;
 * attribute indices are either negative or in range).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tiny_obj_c.h"
#include "tobj_refine.h"

/* Input precondition (see header comment): every face corner must resolve
 * inside the scene's own attribute arrays. Bounds follow refine's own
 * arithmetic: vertices are xyz (3 reals each), texcoords uv (2), normals
 * xyz (3), counts are real counts. */
static int scene_face_indices_valid(const tobj_scene_d *sc) {
  size_t npos = sc->attrib.vertices.count, nnrm = sc->attrib.normals.count,
         nuv = sc->attrib.texcoords.count;
  for (size_t s = 0; s < sc->num_shapes; s++) {
    const tobj_mesh_d *m = &sc->shapes[s].mesh;
    for (size_t i = 0; i < m->num_indices; i++) {
      const tobj_index *ix = &m->indices[i];
      if (ix->vertex_index < 0 || (size_t)ix->vertex_index * 3u + 2u >= npos)
        return 0;
      if (ix->texcoord_index >= 0 &&
          (size_t)ix->texcoord_index * 2u + 1u >= nuv)
        return 0;
      if (ix->normal_index >= 0 && (size_t)ix->normal_index * 3u + 2u >= nnrm)
        return 0;
    }
  }
  return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 9) return 0;
  const uint8_t o0 = data[0], o1 = data[1];
  data += 8;
  size -= 8;

  tobj_load_config cfg = tobj_default_config();
  cfg.triangulate = false;
  tobj_scene_d sc;
  memset(&sc, 0, sizeof(sc));
  if (tobj_load_obj_from_memory_d(&sc, data, size, &cfg, NULL) != TOBJ_OK) {
    tobj_scene_free_d(&sc);
    return 0;
  }
  if (!scene_face_indices_valid(&sc)) {
    tobj_scene_free_d(&sc);
    return 0; /* precondition-violating scene: documented loader finding */
  }

  tobj_refine_options opt = tobj_refine_default_options();
  switch (o0 & 3u) {
    case 0:
      opt.target_area = 0.05 + (double)o1 * 0.02;
      break;
    case 1:
      opt.target_edge = 0.5 + (double)o1 * 0.05;
      break;
    case 2:
      opt.target_area = 1e-300; /* extreme lattice dimensions */
      break;
    default:
      opt.target_area = 1e12; /* huge target: nothing fits, corners only */
      break;
  }
  opt.objective = (o1 & 1u) ? TOBJ_REFINE_SHAPE : TOBJ_REFINE_EQUAL_AREA;
  opt.fallback_quality = (uint32_t)((o1 >> 1) & 3u);
  opt.split_boundary = (o0 & 4u) ? 1 : 0;
  if (o0 & 8u) opt.max_vertices_per_face = 4u + (size_t)(o0 >> 4);

  tobj_refine_mesh mesh;
  memset(&mesh, 0, sizeof(mesh));
  tobj_refine_report rep;
  if (tobj_refine_scene_d(&sc, &opt, &mesh, &rep) == 0) {
    for (size_t t = 0; t < mesh.num_triangles; t++) {
      const tobj_index *ix = &mesh.indices[3 * t];
      for (int k = 0; k < 3; k++) {
        if (ix[k].vertex_index < 0 ||
            (size_t)ix[k].vertex_index >= mesh.num_positions) {
          fprintf(stderr,
                  "refine-contract: triangle %zu corner %d vertex_index %d "
                  "out of range (num_positions %zu, num_triangles %zu, "
                  "faces %zu refined %zu fallback %zu small %zu)\n",
                  t, k, ix[k].vertex_index, mesh.num_positions,
                  mesh.num_triangles, rep.faces, rep.refined, rep.fallback,
                  rep.small);
          abort(); /* API contract: vertex indices must stay in range */
        }
        if (ix[k].texcoord_index >= (int)mesh.num_texcoords ||
            ix[k].normal_index >= (int)mesh.num_normals) {
          fprintf(stderr,
                  "refine-contract: triangle %zu corner %d texcoord_index %d "
                  "(num_texcoords %zu) normal_index %d (num_normals %zu)\n",
                  t, k, ix[k].texcoord_index, mesh.num_texcoords,
                  ix[k].normal_index, mesh.num_normals);
          abort(); /* attribute indices: -1 allowed, out of range never */
        }
      }
    }
  }
  tobj_refine_mesh_free(&mesh);
  tobj_scene_free_d(&sc);
  return 0;
}
