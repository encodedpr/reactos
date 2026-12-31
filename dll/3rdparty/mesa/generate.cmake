set(glapi_inputs
    src/glx/libgl-symbols.txt
    src/mesa/glapi/glapi/gen/AMD_depth_clamp_separate.xml
    src/mesa/glapi/glapi/gen/AMD_draw_buffers_blend.xml
    src/mesa/glapi/glapi/gen/AMD_gpu_shader_int64.xml
    src/mesa/glapi/glapi/gen/AMD_performance_monitor.xml
    src/mesa/glapi/glapi/gen/ARB_ES2_compatibility.xml
    src/mesa/glapi/glapi/gen/ARB_ES3_compatibility.xml
    src/mesa/glapi/glapi/gen/ARB_base_instance.xml
    src/mesa/glapi/glapi/gen/ARB_bindless_texture.xml
    src/mesa/glapi/glapi/gen/ARB_blend_func_extended.xml
    src/mesa/glapi/glapi/gen/ARB_clear_buffer_object.xml
    src/mesa/glapi/glapi/gen/ARB_clear_texture.xml
    src/mesa/glapi/glapi/gen/ARB_clip_control.xml
    src/mesa/glapi/glapi/gen/ARB_color_buffer_float.xml
    src/mesa/glapi/glapi/gen/ARB_compressed_texture_pixel_storage.xml
    src/mesa/glapi/glapi/gen/ARB_compute_shader.xml
    src/mesa/glapi/glapi/gen/ARB_compute_variable_group_size.xml
    src/mesa/glapi/glapi/gen/ARB_copy_buffer.xml
    src/mesa/glapi/glapi/gen/ARB_copy_image.xml
    src/mesa/glapi/glapi/gen/ARB_debug_output.xml
    src/mesa/glapi/glapi/gen/ARB_depth_buffer_float.xml
    src/mesa/glapi/glapi/gen/ARB_depth_clamp.xml
    src/mesa/glapi/glapi/gen/ARB_direct_state_access.xml
    src/mesa/glapi/glapi/gen/ARB_draw_buffers.xml
    src/mesa/glapi/glapi/gen/ARB_draw_buffers_blend.xml
    src/mesa/glapi/glapi/gen/ARB_draw_elements_base_vertex.xml
    src/mesa/glapi/glapi/gen/ARB_draw_indirect.xml
    src/mesa/glapi/glapi/gen/ARB_draw_instanced.xml
    src/mesa/glapi/glapi/gen/ARB_framebuffer_no_attachments.xml
    src/mesa/glapi/glapi/gen/ARB_framebuffer_object.xml
    src/mesa/glapi/glapi/gen/ARB_get_program_binary.xml
    src/mesa/glapi/glapi/gen/ARB_get_texture_sub_image.xml
    src/mesa/glapi/glapi/gen/ARB_gl_spirv.xml
    src/mesa/glapi/glapi/gen/ARB_gpu_shader5.xml
    src/mesa/glapi/glapi/gen/ARB_gpu_shader_fp64.xml
    src/mesa/glapi/glapi/gen/ARB_gpu_shader_int64.xml
    src/mesa/glapi/glapi/gen/ARB_indirect_parameters.xml
    src/mesa/glapi/glapi/gen/ARB_instanced_arrays.xml
    src/mesa/glapi/glapi/gen/ARB_internalformat_query.xml
    src/mesa/glapi/glapi/gen/ARB_internalformat_query2.xml
    src/mesa/glapi/glapi/gen/ARB_invalidate_subdata.xml
    src/mesa/glapi/glapi/gen/ARB_map_buffer_range.xml
    src/mesa/glapi/glapi/gen/ARB_multi_bind.xml
    src/mesa/glapi/glapi/gen/ARB_pipeline_statistics_query.xml
    src/mesa/glapi/glapi/gen/ARB_program_interface_query.xml
    src/mesa/glapi/glapi/gen/ARB_robustness.xml
    src/mesa/glapi/glapi/gen/ARB_sample_shading.xml
    src/mesa/glapi/glapi/gen/ARB_sampler_objects.xml
    src/mesa/glapi/glapi/gen/ARB_seamless_cube_map.xml
    src/mesa/glapi/glapi/gen/ARB_separate_shader_objects.xml
    src/mesa/glapi/glapi/gen/ARB_shader_atomic_counters.xml
    src/mesa/glapi/glapi/gen/ARB_shader_image_load_store.xml
    src/mesa/glapi/glapi/gen/ARB_shader_storage_buffer_object.xml
    src/mesa/glapi/glapi/gen/ARB_shader_subroutine.xml
    src/mesa/glapi/glapi/gen/ARB_shading_language_include.xml
    src/mesa/glapi/glapi/gen/ARB_sparse_buffer.xml
    src/mesa/glapi/glapi/gen/ARB_sparse_texture.xml
    src/mesa/glapi/glapi/gen/ARB_spirv_extensions.xml
    src/mesa/glapi/glapi/gen/ARB_sync.xml
    src/mesa/glapi/glapi/gen/ARB_tessellation_shader.xml
    src/mesa/glapi/glapi/gen/ARB_texture_barrier.xml
    src/mesa/glapi/glapi/gen/ARB_texture_buffer_object.xml
    src/mesa/glapi/glapi/gen/ARB_texture_buffer_range.xml
    src/mesa/glapi/glapi/gen/ARB_texture_compression_rgtc.xml
    src/mesa/glapi/glapi/gen/ARB_texture_cube_map_array.xml
    src/mesa/glapi/glapi/gen/ARB_texture_float.xml
    src/mesa/glapi/glapi/gen/ARB_texture_gather.xml
    src/mesa/glapi/glapi/gen/ARB_texture_multisample.xml
    src/mesa/glapi/glapi/gen/ARB_texture_rg.xml
    src/mesa/glapi/glapi/gen/ARB_texture_rgb10_a2ui.xml
    src/mesa/glapi/glapi/gen/ARB_texture_storage.xml
    src/mesa/glapi/glapi/gen/ARB_texture_storage_multisample.xml
    src/mesa/glapi/glapi/gen/ARB_texture_view.xml
    src/mesa/glapi/glapi/gen/ARB_uniform_buffer_object.xml
    src/mesa/glapi/glapi/gen/ARB_vertex_array_object.xml
    src/mesa/glapi/glapi/gen/ARB_vertex_attrib_64bit.xml
    src/mesa/glapi/glapi/gen/ARB_vertex_attrib_binding.xml
    src/mesa/glapi/glapi/gen/ARB_vertex_type_2_10_10_10_rev.xml
    src/mesa/glapi/glapi/gen/ARB_viewport_array.xml
    src/mesa/glapi/glapi/gen/EXT_EGL_image_storage.xml
    src/mesa/glapi/glapi/gen/EXT_direct_state_access.xml
    src/mesa/glapi/glapi/gen/EXT_draw_buffers2.xml
    src/mesa/glapi/glapi/gen/EXT_external_objects.xml
    src/mesa/glapi/glapi/gen/EXT_external_objects_fd.xml
    src/mesa/glapi/glapi/gen/EXT_external_objects_win32.xml
    src/mesa/glapi/glapi/gen/EXT_framebuffer_object.xml
    src/mesa/glapi/glapi/gen/EXT_gpu_shader4.xml
    src/mesa/glapi/glapi/gen/EXT_mesh_shader.xml
    src/mesa/glapi/glapi/gen/EXT_multisampled_render_to_texture.xml
    src/mesa/glapi/glapi/gen/EXT_packed_depth_stencil.xml
    src/mesa/glapi/glapi/gen/EXT_provoking_vertex.xml
    src/mesa/glapi/glapi/gen/EXT_separate_shader_objects.xml
    src/mesa/glapi/glapi/gen/EXT_shader_image_load_store.xml
    src/mesa/glapi/glapi/gen/EXT_shader_pixel_local_storage.xml
    src/mesa/glapi/glapi/gen/EXT_texture_array.xml
    src/mesa/glapi/glapi/gen/EXT_texture_integer.xml
    src/mesa/glapi/glapi/gen/EXT_texture_storage.xml
    src/mesa/glapi/glapi/gen/EXT_texture_storage_compression.xml
    src/mesa/glapi/glapi/gen/EXT_transform_feedback.xml
    src/mesa/glapi/glapi/gen/EXT_vertex_attrib_64bit.xml
    src/mesa/glapi/glapi/gen/EXT_window_rectangles.xml
    src/mesa/glapi/glapi/gen/GL3x.xml
    src/mesa/glapi/glapi/gen/GL4x.xml
    src/mesa/glapi/glapi/gen/GREMEDY_string_marker.xml
    src/mesa/glapi/glapi/gen/INTEL_performance_query.xml
    src/mesa/glapi/glapi/gen/KHR_context_flush_control.xml
    src/mesa/glapi/glapi/gen/KHR_debug.xml
    src/mesa/glapi/glapi/gen/KHR_robustness.xml
    src/mesa/glapi/glapi/gen/KHR_robustness_es.xml
    src/mesa/glapi/glapi/gen/KHR_shader_subgroup.xml
    src/mesa/glapi/glapi/gen/KHR_texture_compression_astc.xml
    src/mesa/glapi/glapi/gen/MESA_map_buffer_client_pointer.xml
    src/mesa/glapi/glapi/gen/MESA_tile_raster_order.xml
    src/mesa/glapi/glapi/gen/NV_alpha_to_coverage_dither_control.xml
    src/mesa/glapi/glapi/gen/NV_conditional_render.xml
    src/mesa/glapi/glapi/gen/NV_copy_image.xml
    src/mesa/glapi/glapi/gen/NV_half_float.xml
    src/mesa/glapi/glapi/gen/NV_primitive_restart.xml
    src/mesa/glapi/glapi/gen/NV_texture_barrier.xml
    src/mesa/glapi/glapi/gen/NV_timeline_semaphore.xml
    src/mesa/glapi/glapi/gen/NV_viewport_swizzle.xml
    src/mesa/glapi/glapi/gen/OES_EGL_image.xml
    src/mesa/glapi/glapi/gen/OES_fixed_point.xml
    src/mesa/glapi/glapi/gen/OES_single_precision.xml
    src/mesa/glapi/glapi/gen/OES_texture_compression_astc.xml
    src/mesa/glapi/glapi/gen/OVR_multiview.xml
    src/mesa/glapi/glapi/gen/OVR_multiview_multisampled_render_to_texture.xml
    src/mesa/glapi/glapi/gen/apiexec.py
    src/mesa/glapi/glapi/gen/es_EXT.xml
    src/mesa/glapi/glapi/gen/glX_API.xml
    src/mesa/glapi/glapi/gen/glX_XML.py
    src/mesa/glapi/glapi/gen/glX_proto_common.py
    src/mesa/glapi/glapi/gen/gl_API.dtd
    src/mesa/glapi/glapi/gen/gl_API.xml
    src/mesa/glapi/glapi/gen/gl_XML.py
    src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    src/mesa/glapi/glapi/gen/gl_and_glX_API.xml
    src/mesa/glapi/glapi/gen/license.py
    src/mesa/glapi/glapi/gen/marshal_XML.py
    src/mesa/glapi/glapi/gen/static_data.py
    src/mesa/glapi/glapi/gen/typeexpr.py
    src/mesa/glapi/glapi/registry/gl.xml
    src/mesa/glapi/new/genCommon.py)

mesa_generate(OUTPUT src/util/format/u_format_gen.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/util/format/u_format_gen.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/format/u_format_table.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/format/u_format.yaml
        --enums
    DEPENDS
        src/util/format/u_format_table.py
        src/util/format/u_format.yaml
        src/util/format/u_format_pack.py
        src/util/format/u_format_parse.py
        capture.py)

mesa_generate(OUTPUT src/compiler/builtin_types.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/builtin_types_h.py
        src/compiler/builtin_types.h
    DEPENDS
        src/compiler/builtin_types_h.py
        src/compiler/builtin_types.py)

mesa_generate(OUTPUT src/compiler/ir_expression_operation.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/compiler/ir_expression_operation.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/ir_expression_operation.py
        enum
    DEPENDS
        src/compiler/glsl/ir_expression_operation.py
        capture.py)

mesa_generate(OUTPUT src/compiler/nir/nir_builder_opcodes.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/compiler/nir/nir_builder_opcodes.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/nir/nir_builder_opcodes_h.py
    DEPENDS
        src/compiler/nir/nir_builder_opcodes_h.py
        src/compiler/nir/nir_intrinsics.py
        src/compiler/nir/nir_opcodes.py
        capture.py)

mesa_generate(OUTPUT src/compiler/nir/nir_intrinsics.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/nir/nir_intrinsics_h.py
        --out
        src/compiler/nir/nir_intrinsics.h
    DEPENDS
        src/compiler/nir/nir_intrinsics_h.py
        src/compiler/nir/nir_intrinsics.py)

mesa_generate(OUTPUT src/compiler/nir/nir_intrinsics_indices.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/nir/nir_intrinsics_indices_h.py
        --out
        src/compiler/nir/nir_intrinsics_indices.h
    DEPENDS
        src/compiler/nir/nir_intrinsics_indices_h.py
        src/compiler/nir/nir_intrinsics.py)

mesa_generate(OUTPUT src/compiler/nir/nir_opcodes.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/compiler/nir/nir_opcodes.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/nir/nir_opcodes_h.py
    DEPENDS
        src/compiler/nir/nir_opcodes_h.py
        src/compiler/nir/nir_intrinsics.py
        src/compiler/nir/nir_opcodes.py
        capture.py)

mesa_generate(OUTPUT src/util/shader_stats.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/util/shader_stats.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/process_shader_stats.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/shader_stats.rnc
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/shader_stats.xml
    DEPENDS
        src/util/process_shader_stats.py
        src/util/shader_stats.rnc
        src/util/shader_stats.xml
        capture.py)

mesa_generate(OUTPUT src/compiler/glsl/glcpp/glcpp-lex.c
    COMMAND ${MESA_FLEX}
        --wincompat
        -DYY_USE_CONST=
        -o
        src/compiler/glsl/glcpp/glcpp-lex.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/glcpp/glcpp-lex.l
    DEPENDS
        src/compiler/glsl/glcpp/glcpp-lex.l)

mesa_generate(OUTPUT src/compiler/glsl/glcpp/glcpp-parse.c src/compiler/glsl/glcpp/glcpp-parse.h
    COMMAND ${MESA_BISON}
        -o
        src/compiler/glsl/glcpp/glcpp-parse.c
        -p
        glcpp_parser_
        --defines=src/compiler/glsl/glcpp/glcpp-parse.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/glcpp/glcpp-parse.y
    DEPENDS
        src/compiler/glsl/glcpp/glcpp-parse.y)

mesa_generate(OUTPUT src/compiler/glsl/glsl_parser.cpp src/compiler/glsl/glsl_parser.h
    COMMAND ${MESA_BISON}
        -o
        src/compiler/glsl/glsl_parser.cpp
        -p
        _mesa_glsl_
        --defines=src/compiler/glsl/glsl_parser.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/glsl_parser.yy
    DEPENDS
        src/compiler/glsl/glsl_parser.yy)

mesa_generate(OUTPUT src/compiler/glsl/astc_glsl.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/xxd.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/astc_decoder.glsl
        src/compiler/glsl/astc_glsl.h
        -n
        astc_source
    DEPENDS
        src/util/xxd.py
        src/compiler/glsl/astc_decoder.glsl)

mesa_generate(OUTPUT src/compiler/glsl/bc1_glsl.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/xxd.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/bc1.glsl
        src/compiler/glsl/bc1_glsl.h
        -n
        bc1_source
    DEPENDS
        src/util/xxd.py
        src/compiler/glsl/bc1.glsl)

mesa_generate(OUTPUT src/compiler/glsl/bc4_glsl.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/xxd.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/bc4.glsl
        src/compiler/glsl/bc4_glsl.h
        -n
        bc4_source
    DEPENDS
        src/util/xxd.py
        src/compiler/glsl/bc4.glsl)

mesa_generate(OUTPUT src/compiler/glsl/cross_platform_settings_piece_all.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/xxd.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/CrossPlatformSettings_piece_all.glsl
        src/compiler/glsl/cross_platform_settings_piece_all.h
        -n
        cross_platform_settings_piece_all_header
    DEPENDS
        src/util/xxd.py
        src/compiler/glsl/CrossPlatformSettings_piece_all.glsl)

mesa_generate(OUTPUT src/compiler/glsl/etc2_rgba_stitch_glsl.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/xxd.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/etc2_rgba_stitch.glsl
        src/compiler/glsl/etc2_rgba_stitch_glsl.h
        -n
        etc2_rgba_stitch_source
    DEPENDS
        src/util/xxd.py
        src/compiler/glsl/etc2_rgba_stitch.glsl)

mesa_generate(OUTPUT src/compiler/glsl/float64_glsl.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/xxd.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/float64.glsl
        src/compiler/glsl/float64_glsl.h
        -n
        float64_source
    DEPENDS
        src/util/xxd.py
        src/compiler/glsl/float64.glsl)

mesa_generate(OUTPUT src/compiler/glsl/ir_expression_operation_constant.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/compiler/glsl/ir_expression_operation_constant.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/ir_expression_operation.py
        constant
    DEPENDS
        src/compiler/glsl/ir_expression_operation.py
        capture.py)

mesa_generate(OUTPUT src/compiler/glsl/ir_expression_operation_strings.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/compiler/glsl/ir_expression_operation_strings.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/ir_expression_operation.py
        strings
    DEPENDS
        src/compiler/glsl/ir_expression_operation.py
        capture.py)

mesa_generate(OUTPUT src/compiler/glsl/glsl_lexer.cpp
    COMMAND ${MESA_FLEX}
        --wincompat
        -DYY_USE_CONST=
        -D__STDC_VERSION__=199901
        -o
        src/compiler/glsl/glsl_lexer.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/glsl/glsl_lexer.ll
    DEPENDS
        src/compiler/glsl/glsl_lexer.ll)

mesa_generate(OUTPUT src/compiler/builtin_types.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/builtin_types_c.py
        src/compiler/builtin_types.c
    DEPENDS
        src/compiler/builtin_types_c.py
        src/compiler/builtin_types.py)

mesa_generate(OUTPUT src/compiler/nir/nir_opt_algebraic.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/nir/nir_opt_algebraic.py
        --out
        src/compiler/nir/nir_opt_algebraic.c
    DEPENDS
        src/compiler/nir/nir_opt_algebraic.py
        src/compiler/nir/nir_algebraic.py
        src/compiler/nir/nir_opcodes.py)

mesa_generate(OUTPUT src/compiler/nir/nir_opcodes.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/compiler/nir/nir_opcodes.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/nir/nir_opcodes_c.py
    DEPENDS
        src/compiler/nir/nir_opcodes_c.py
        src/compiler/nir/nir_intrinsics.py
        src/compiler/nir/nir_opcodes.py
        capture.py)

mesa_generate(OUTPUT src/compiler/nir/nir_constant_expressions.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/compiler/nir/nir_constant_expressions.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/nir/nir_constant_expressions.py
    DEPENDS
        src/compiler/nir/nir_constant_expressions.py
        src/compiler/nir/nir_intrinsics.py
        src/compiler/nir/nir_opcodes.py
        capture.py)

mesa_generate(OUTPUT src/compiler/nir/nir_intrinsics.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/nir/nir_intrinsics_c.py
        --out
        src/compiler/nir/nir_intrinsics.c
    DEPENDS
        src/compiler/nir/nir_intrinsics_c.py
        src/compiler/nir/nir_intrinsics.py)

mesa_generate(OUTPUT src/compiler/spirv/spirv_info.h src/compiler/spirv/spirv_info.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/spirv/spirv_info_gen.py
        --json
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/spirv/spirv.core.grammar.json
        --out-h
        src/compiler/spirv/spirv_info.h
        --out-c
        src/compiler/spirv/spirv_info.c
    DEPENDS
        src/compiler/spirv/spirv_info_gen.py
        src/compiler/spirv/spirv.core.grammar.json)

mesa_generate(OUTPUT src/compiler/spirv/vtn_generator_ids.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/spirv/vtn_generator_ids_h.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/spirv/spir-v.xml
        src/compiler/spirv/vtn_generator_ids.h
    DEPENDS
        src/compiler/spirv/vtn_generator_ids_h.py
        src/compiler/spirv/spir-v.xml)

mesa_generate(OUTPUT src/compiler/spirv/vtn_gather_types.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/spirv/vtn_gather_types_c.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/spirv/spirv.core.grammar.json
        src/compiler/spirv/vtn_gather_types.c
    DEPENDS
        src/compiler/spirv/vtn_gather_types_c.py
        src/compiler/spirv/spirv.core.grammar.json)

mesa_generate(OUTPUT src/gallium/auxiliary/draw_nir_lower_opcodes.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/gallium/auxiliary/draw_nir_lower_opcodes.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/gallium/auxiliary/draw/draw_nir_lower_opcodes.py
        -p
        ${CMAKE_CURRENT_SOURCE_DIR}/src/compiler/nir
    DEPENDS
        src/gallium/auxiliary/draw/draw_nir_lower_opcodes.py
        src/compiler/nir/nir_algebraic.py
        src/compiler/nir/nir_opcodes.py
        capture.py)

mesa_generate(OUTPUT src/gallium/auxiliary/tr_util.c src/gallium/auxiliary/tr_util.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/gallium/auxiliary/driver_trace/enums2names.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/gallium/include/pipe/p_defines.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/gallium/include/pipe/p_video_enums.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/blend.h
        -C
        src/gallium/auxiliary/tr_util.c
        -H
        src/gallium/auxiliary/tr_util.h
    DEPENDS
        src/gallium/include/pipe/p_defines.h
        src/gallium/include/pipe/p_video_enums.h
        src/util/blend.h
        src/gallium/auxiliary/driver_trace/enums2names.py)

mesa_generate(OUTPUT src/gallium/auxiliary/u_tracepoints.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/gallium/auxiliary/util/u_tracepoints.py
        -p
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/perf
        -H
        src/gallium/auxiliary/u_tracepoints.h
    DEPENDS
        src/gallium/auxiliary/util/u_tracepoints.py
        src/util/perf/u_trace.py)

mesa_generate(OUTPUT src/gallium/auxiliary/u_tracepoints.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/gallium/auxiliary/util/u_tracepoints.py
        -p
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/perf
        -C
        src/gallium/auxiliary/u_tracepoints.c
    DEPENDS
        src/gallium/auxiliary/util/u_tracepoints.py
        src/util/perf/u_trace.py)

mesa_generate(OUTPUT src/gallium/auxiliary/u_indices_gen.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/gallium/auxiliary/indices/u_indices_gen.py
        src/gallium/auxiliary/u_indices_gen.c
    DEPENDS
        src/gallium/auxiliary/indices/u_indices_gen.py)

mesa_generate(OUTPUT src/gallium/auxiliary/u_unfilled_gen.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/gallium/auxiliary/indices/u_unfilled_gen.py
        src/gallium/auxiliary/u_unfilled_gen.c
    DEPENDS
        src/gallium/auxiliary/indices/u_unfilled_gen.py)

mesa_generate(OUTPUT src/gallium/targets/wgl/gallium_wgl.def
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/bin/gen_vs_module_defs.py
        --in_file
        ${CMAKE_CURRENT_SOURCE_DIR}/src/gallium/targets/wgl/gallium_wgl.def.in
        --out_file
        src/gallium/targets/wgl/gallium_wgl.def
        --compiler_abi
        gcc
        --compiler_id
        gcc
        --cpu_family
        x86
    DEPENDS
        src/gallium/targets/wgl/gallium_wgl.def.in
        bin/gen_vs_module_defs.py)

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/glapi_mapi_tmp.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/glapi_mapi_tmp.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/mapi_abi.py
        --printer
        glapi
        --gl_symbols
        ${CMAKE_CURRENT_SOURCE_DIR}/src/glx/libgl-symbols.txt
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    DEPENDS
        src/mesa/glapi/mapi_abi.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/shared-glapi/shared_glapi_mapi_tmp.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/shared-glapi/shared_glapi_mapi_tmp.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/mapi_abi.py
        --printer
        shared-glapi
        --gl_symbols
        ${CMAKE_CURRENT_SOURCE_DIR}/src/glx/libgl-symbols.txt
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    DEPENDS
        src/mesa/glapi/mapi_abi.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/program/lex.yy.c
    COMMAND ${MESA_FLEX}
        --wincompat
        -DYY_USE_CONST=
        -o
        src/mesa/program/lex.yy.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/program/program_lexer.l
    DEPENDS
        src/mesa/program/program_lexer.l)

mesa_generate(OUTPUT src/git_sha1.h
    COMMAND ${CMAKE_COMMAND} -E env MESA_GIT_SHA1_OVERRIDE= ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/bin/git_sha1_gen.py
        --output
        src/git_sha1.h
    DEPENDS
        bin/git_sha1_gen.py)

mesa_generate(OUTPUT src/mesa/format_info.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/format_info.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/main/format_info.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/main/formats.csv
    DEPENDS
        src/mesa/main/format_info.py
        src/mesa/main/formats.csv
        src/mesa/main/format_parser.py
        capture.py)

mesa_generate(OUTPUT src/mesa/get_hash.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/get_hash.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/main/get_hash_generator.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    DEPENDS
        src/mesa/main/get_hash_generator.py
        src/mesa/main/get_hash_params.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/api_beginend_init.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/api_beginend_init.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/api_beginend_init_h.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    DEPENDS
        src/mesa/glapi/glapi/gen/api_beginend_init_h.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/api_exec_decl.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/api_exec_decl.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/api_exec_decl_h.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    DEPENDS
        src/mesa/glapi/glapi/gen/api_exec_decl_h.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/api_hw_select_init.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/api_hw_select_init.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/api_hw_select_init_h.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_API.xml
    DEPENDS
        src/mesa/glapi/glapi/gen/api_hw_select_init_h.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/api_save.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/api_save.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/api_save_h.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    DEPENDS
        src/mesa/glapi/glapi/gen/api_save_h.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/api_save_init.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/api_save_init.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/api_save_init_h.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    DEPENDS
        src/mesa/glapi/glapi/gen/api_save_init_h.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/dispatch.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/dispatch.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_table.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
        -m
        dispatch
    DEPENDS
        src/mesa/glapi/glapi/gen/gl_table.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/marshal_generated.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/marshal_generated.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/marshal_generated_h.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
        4
    DEPENDS
        src/mesa/glapi/glapi/gen/marshal_generated_h.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/program/program_parse.tab.c src/mesa/program/program_parse.tab.h
    COMMAND ${MESA_BISON}
        -o
        src/mesa/program/program_parse.tab.c
        --defines=src/mesa/program/program_parse.tab.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/program/program_parse.y
    DEPENDS
        src/mesa/program/program_parse.y)

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/api_exec_init.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/api_exec_init.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/api_exec_init.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    DEPENDS
        src/mesa/glapi/glapi/gen/api_exec_init.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/api_trace.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/api_trace.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/api_trace_c.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
    DEPENDS
        src/mesa/glapi/glapi/gen/api_trace_c.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/enums.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/enums.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_enums.py
        -f
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/registry/gl.xml
    DEPENDS
        src/mesa/glapi/glapi/gen/gl_enums.py
        capture.py
        ${glapi_inputs})

mesa_generate(OUTPUT src/mesa/format_fallback.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/main/format_fallback.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/main/formats.csv
        src/mesa/format_fallback.c
    DEPENDS
        src/mesa/main/format_fallback.py
        src/mesa/main/formats.csv
        src/mesa/main/format_parser.py)

mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/unmarshal_table.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/mesa/glapi/glapi/gen/unmarshal_table.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/unmarshal_table_c.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
        4
    DEPENDS
        src/mesa/glapi/glapi/gen/unmarshal_table_c.py
        capture.py
        ${glapi_inputs})

foreach(i RANGE 0 7)
    mesa_generate(OUTPUT src/mesa/glapi/glapi/gen/marshal_generated${i}.c
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
            src/mesa/glapi/glapi/gen/marshal_generated${i}.c
            ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/marshal_generated_c.py
            ${CMAKE_CURRENT_SOURCE_DIR}/src/mesa/glapi/glapi/gen/gl_and_es_API.xml
            ${i}
            8
            4
        DEPENDS
            src/mesa/glapi/glapi/gen/marshal_generated_c.py
            capture.py
            ${glapi_inputs})
endforeach()

mesa_generate(OUTPUT src/util/format/u_format_table.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/util/format/u_format_table.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/format/u_format_table.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/format/u_format.yaml
    DEPENDS
        src/util/format/u_format_table.py
        src/util/format/u_format.yaml
        src/util/format/u_format_pack.py
        src/util/format/u_format_parse.py
        capture.py)

mesa_generate(OUTPUT src/util/format/u_format_pack.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/util/format/u_format_pack.h
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/format/u_format_table.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/format/u_format.yaml
        --header
    DEPENDS
        src/util/format/u_format_table.py
        src/util/format/u_format.yaml
        src/util/format/u_format_pack.py
        src/util/format/u_format_parse.py
        capture.py)

mesa_generate(OUTPUT src/util/format_srgb.c
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/capture.py
        src/util/format_srgb.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/format_srgb.py
    DEPENDS
        src/util/format_srgb.py
        capture.py)

mesa_generate(OUTPUT src/util/driconf_static.h
    COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/driconf_static.py
        ${CMAKE_CURRENT_SOURCE_DIR}/src/util/00-mesa-defaults.conf
        src/util/driconf_static.h
    DEPENDS
        src/util/driconf_static.py
        src/util/00-mesa-defaults.conf)
