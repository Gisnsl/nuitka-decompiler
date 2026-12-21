// ExportDecompiled: program=sample_app.cpython-312-x86_64-linux-gnu.so language=x86:LE:64:default non-external functions=504
// Largest 15 functions (name address body_bytes):
//   FUN_00138410 00138410 17160
//   FUN_00110e80 00110e80 11653
//   FUN_001491b0 001491b0 4920
//   FUN_001471b0 001471b0 4913
//   FUN_0011d020 0011d020 3779
//   FUN_0014eaa0 0014eaa0 3617
//   FUN_0011fb20 0011fb20 3291
//   FUN_0014db40 0014db40 3210
//   FUN_00127620 00127620 2936
//   FUN_0011e100 0011e100 2826
//   FUN_00136e40 00136e40 2725
//   FUN_00136360 00136360 2695
//   FUN_00134f50 00134f50 2635
//   FUN_00133640 00133640 2597
//   FUN_00120fc0 00120fc0 2551

// ===== PyInit_sample_app @ 00114ee0 body_bytes=44 =====

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void PyInit_sample_app(void)

{
  _DAT_0015d4e8 = PTR_s_sample_app_0015fdf8;
  _DAT_0015d508 = &DAT_0015e780;
  PyModuleDef_Init(&DAT_0015d4c0);
  return;
}



// ===== FUN_00138410 @ 00138410 body_bytes=17160 =====

/* WARNING: Type propagation algorithm not settling */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

byte ******* FUN_00138410(byte *******param_1,byte *******param_2,char *param_3)

{
  undefined8 *puVar1;
  byte bVar2;
  byte ***pppbVar3;
  byte ****ppppbVar4;
  byte ****ppppbVar5;
  code *pcVar6;
  undefined *puVar7;
  undefined4 uVar8;
  int iVar9;
  undefined8 uVar10;
  size_t sVar11;
  undefined8 uVar12;
  long *plVar13;
  byte *******pppppppbVar14;
  byte ******ppppppbVar15;
  byte *******pppppppbVar16;
  byte ******ppppppbVar17;
  long lVar18;
  byte *****pppppbVar19;
  long *plVar20;
  byte *******pppppppbVar21;
  byte *******pppppppbVar22;
  byte ******ppppppbVar23;
  undefined1 uVar24;
  char cVar25;
  undefined4 uVar26;
  undefined1 *puVar27;
  undefined4 uVar28;
  long lVar29;
  undefined4 uVar30;
  ulong uVar31;
  byte *pbVar32;
  byte ******ppppppbVar33;
  byte ******ppppppbVar34;
  undefined4 uVar35;
  uint uVar36;
  ulong uVar37;
  undefined4 uVar38;
  undefined4 uVar39;
  undefined4 uVar40;
  undefined4 uVar41;
  byte *******pppppppbVar42;
  uint uVar43;
  undefined4 uVar44;
  int iVar45;
  byte *******pppppppbVar46;
  byte *******pppppppbVar47;
  long in_FS_OFFSET;
  bool bVar48;
  byte ******ppppppbStack_2c8;
  undefined4 local_2bc;
  undefined4 local_2b8;
  undefined4 local_2b4;
  undefined4 local_2b0;
  undefined4 local_2ac;
  undefined4 local_2a8;
  undefined4 local_2a4;
  undefined4 local_2a0;
  undefined4 local_29c;
  undefined4 local_298;
  undefined4 local_294;
  undefined4 local_290;
  undefined4 local_28c;
  undefined4 local_288;
  undefined4 local_284;
  undefined4 local_280;
  undefined4 local_27c;
  undefined4 local_278;
  undefined4 local_274;
  undefined4 local_270;
  undefined4 local_26c;
  undefined4 local_268;
  undefined4 local_264;
  undefined4 local_260;
  undefined4 local_25c;
  undefined4 local_258;
  undefined4 local_254;
  undefined4 local_250;
  undefined4 local_24c;
  undefined4 local_248;
  undefined4 local_244;
  undefined4 local_240;
  undefined4 local_23c;
  undefined4 local_238;
  undefined4 local_234;
  undefined4 local_230;
  undefined4 local_22c;
  undefined4 local_228;
  undefined4 local_224;
  undefined4 local_220;
  undefined4 local_21c;
  undefined4 local_218;
  undefined4 local_214;
  undefined4 local_210;
  undefined4 local_20c;
  undefined4 local_208;
  undefined4 local_204;
  undefined4 local_200;
  undefined4 local_1fc;
  undefined4 local_1f8;
  undefined4 local_1f4;
  undefined4 local_1f0;
  undefined4 local_1ec;
  undefined4 local_1e8;
  undefined4 local_1e4;
  undefined4 local_1e0;
  undefined4 local_1dc;
  undefined4 local_1d8;
  undefined4 local_1d4;
  undefined4 local_1d0;
  undefined4 local_1cc;
  undefined4 local_1c8;
  undefined4 local_1c4;
  ulong local_1c0;
  uint local_1b8;
  undefined4 local_1b4;
  undefined4 local_1b0;
  undefined4 local_1ac;
  undefined4 local_1a8;
  undefined4 local_1a4;
  undefined4 local_1a0;
  undefined4 local_19c;
  undefined4 local_198;
  undefined4 local_194;
  undefined4 local_190;
  undefined4 local_18c;
  undefined4 local_188;
  undefined4 local_184;
  undefined4 local_180;
  undefined4 local_17c;
  undefined4 local_178;
  undefined4 local_174;
  undefined4 local_170;
  undefined4 local_16c;
  undefined4 local_168;
  undefined4 local_164;
  undefined4 local_160;
  undefined4 local_15c;
  undefined4 local_158;
  undefined4 local_154;
  undefined4 local_150;
  undefined4 local_14c;
  undefined4 local_148;
  undefined4 local_144;
  undefined4 local_140;
  undefined4 local_13c;
  undefined4 local_138;
  bool local_131;
  undefined4 local_130;
  undefined4 local_12c;
  undefined4 local_128;
  undefined4 local_124;
  undefined4 local_120;
  undefined4 local_11c;
  undefined4 local_118;
  undefined4 local_114;
  undefined4 local_110;
  undefined4 local_10c;
  undefined4 local_108;
  undefined4 local_104;
  undefined4 local_100;
  undefined4 local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  int local_f0;
  int local_ec;
  uint local_e8;
  undefined4 local_e4;
  byte *******local_e0;
  byte *******local_d8;
  byte *******local_d0;
  byte *******local_c8;
  byte *******local_c0;
  byte *******local_b8;
  byte *******local_b0;
  byte *******local_a0;
  byte *******local_98;
  byte *******local_90;
  byte *******local_88;
  byte *******local_80;
  byte *******local_78;
  byte ******local_70;
  byte ******local_68;
  byte *******local_58;
  byte ******ppppppbStack_50;
  byte ******local_48;
  byte ******local_40 [2];
  
  pppppppbVar46 = (byte *******)(param_3 + 1);
  ppppppbVar15 = (byte ******)&ppppppbStack_2c8;
  pppppppbVar14 = &ppppppbStack_2c8;
  cVar25 = *param_3;
  local_40[0] = *(byte *******)(in_FS_OFFSET + 0x28);
  local_b0 = param_1;
  if (cVar25 == 'U') {
    **param_2 = DAT_00160848;
    ppppppbVar23 = *param_2 + 1;
    goto LAB_00138489;
  }
  **param_2 = (byte *****)0x0;
  pppppppbVar16 = (byte *******)PTR__PyRuntime_0015ce30;
  switch(cVar25) {
  case ':':
    local_80 = (byte *******)&local_78;
    iVar9 = 3;
    do {
      pppppppbVar46 = (byte *******)FUN_00138410(param_1,&local_80,pppppppbVar46);
      iVar9 = iVar9 + -1;
    } while (iVar9 != 0);
    pppppppbVar14 = (byte *******)local_b0[2][0x83c0];
    if (pppppppbVar14 == (byte *******)0x0) {
      local_b8 = (byte *******)local_68;
      pppppppbVar14 = (byte *******)FUN_0010aa90(PTR_PySlice_Type_0015ce78);
      local_68 = (byte ******)local_b8;
    }
    else {
      local_b0[2][0x83c0] = (byte *****)0x0;
      *pppppppbVar14 = (byte ******)0x1;
    }
    if (local_68 == (byte ******)0x0) {
      local_68 = (byte ******)PTR__Py_NoneStruct_0015cf08;
    }
    if (local_78 == (byte *******)0x0) {
      local_78 = (byte *******)PTR__Py_NoneStruct_0015cf08;
    }
    if (local_70 == (byte ******)0x0) {
      local_70 = (byte ******)PTR__Py_NoneStruct_0015cf08;
    }
    if (*(int *)local_68 + 1 != 0) {
      *(int *)local_68 = *(int *)local_68 + 1;
    }
    iVar9 = *(int *)l
// ...[truncated at 6000 chars]


// ===== FUN_00110e80 @ 00110e80 body_bytes=11653 =====

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long * FUN_00110e80(long param_1,long *param_2)

{
  byte bVar1;
  byte bVar2;
  int *piVar3;
  undefined8 *puVar4;
  long *plVar5;
  long *plVar6;
  undefined *puVar7;
  int *piVar8;
  char cVar9;
  int iVar10;
  long lVar11;
  long *plVar12;
  undefined8 *puVar13;
  char *pcVar14;
  char *pcVar15;
  long lVar16;
  undefined8 uVar17;
  int *piVar18;
  long *plVar19;
  long *plVar20;
  long *plVar21;
  undefined8 uVar22;
  code *pcVar23;
  undefined *puVar24;
  long lVar25;
  long lVar26;
  ulong uVar27;
  long lVar28;
  byte bVar29;
  void *__s2;
  void *__s1;
  char **__s;
  undefined *puVar30;
  long in_FS_OFFSET;
  bool bVar31;
  undefined *local_c0;
  undefined *local_a8;
  char *local_98;
  undefined1 *local_90;
  undefined1 *local_88;
  code *local_80;
  undefined1 *local_78;
  undefined8 local_68;
  undefined *puStack_60;
  undefined *local_58;
  int *piStack_50;
  undefined8 local_48;
  long local_40;
  
  plVar6 = DAT_00160c50;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((((DAT_00160c50 != (long *)0x0) && (DAT_00160c50 != param_2)) && (-1 < (int)*DAT_00160c50)) &&
     (lVar11 = *DAT_00160c50 + -1, *DAT_00160c50 = lVar11, lVar11 == 0)) {
    _Py_Dealloc(plVar6);
  }
  DAT_001611a0 = (undefined *)param_2[2];
  DAT_00160c50 = param_2;
  if (DAT_00160eba == '\0') {
    __s = &local_98;
    PyMem_GetAllocator(2,__s);
    DAT_00160c60 = &LAB_00125530;
    if (local_98 == (char *)0x0) {
      DAT_00160c60 = local_90;
    }
    PyMem_GetAllocator(1,__s);
    if (local_98 == (char *)0x0) {
      DAT_00160750 = local_90;
      DAT_00160828 = local_88;
      DAT_00160830 = local_80;
    }
    else {
      DAT_00160750 = &LAB_00125540;
      DAT_00160828 = &LAB_00125550;
      DAT_00160830 = FUN_00125560;
      local_78 = &LAB_00125570;
    }
    DAT_00160748 = local_78;
    FUN_00127620(param_1);
    plVar12 = (long *)PyObject_GetAttrString(param_2,"__name__");
    pcVar14 = (char *)PyUnicode_AsUTF8(plVar12);
    PTR_s_sample_app_0015fdf8 = strdup(pcVar14);
    if (DAT_00160ea0 == 0) {
      DAT_00160ea0 = PyCapsule_New(0x1b,"sentinel",0);
      FUN_0010a9e0(DAT_00160ea0);
      DAT_00160770 = PySys_GetObject("version_info");
      FUN_0013cc60(param_1,&DAT_00160840,"");
      PyStructSequence_InitType(&DAT_00160d00,&PTR_s___nuitka_version___0015e7a0);
      lVar11 = PyStructSequence_New(&DAT_00160d00);
      puVar30 = PTR__PyRuntime_0015ce30;
      iVar10 = *(int *)(PTR__PyRuntime_0015ce30 + 0xd48);
      local_a8 = PTR__PyRuntime_0015ce30;
      DAT_00160818 = lVar11;
      if (iVar10 + 1 == 0) {
        puVar24 = PTR__PyRuntime_0015ce30 + 0xd48;
        *(undefined **)(lVar11 + 0x18) = puVar24;
        *(undefined **)(lVar11 + 0x20) = puVar24;
      }
      else {
        *(int *)(PTR__PyRuntime_0015ce30 + 0xd48) = iVar10 + 1;
        puVar24 = puVar30 + 0xd48;
        *(undefined **)(lVar11 + 0x18) = puVar24;
        if (iVar10 + 2 == 0) {
          *(undefined **)(lVar11 + 0x20) = puVar24;
        }
        else {
          *(int *)(puVar30 + 0xd48) = iVar10 + 2;
          *(undefined **)(lVar11 + 0x20) = puVar24;
          if (iVar10 + 3 != 0) {
            *(int *)(puVar30 + 0xd48) = iVar10 + 3;
          }
        }
      }
      *(undefined **)(lVar11 + 0x28) = puVar30 + 0xd48;
      uVar17 = PyUnicode_FromString("release");
      lVar11 = DAT_00160818;
      *(undefined8 *)(DAT_00160818 + 0x30) = uVar17;
      if (DAT_00160760 != (int *)0x0) goto LAB_001132ea;
      if (DAT_00160758 == (char *)0x0) goto LAB_00113cf2;
      goto LAB_00113c4f;
    }
    local_a8 = PTR__PyRuntime_0015ce30;
    local_c0 = PTR__Py_NoneStruct_0015cf08;
    puVar30 = PTR__Py_TrueStruct_0015cf18;
    do {
      puVar7 = PTR_PyBaseObject_Type_0015cf40;
      _DAT_0015e868 = _DAT_0015e868 | 0x100;
      _DAT_0015e8c0 = 0;
      _DAT_0015e850 = *(undefined8 *)(PTR_PyBaseObject_Type_0015cf40 + 0x90);
      DAT_00160790 = _DAT_0015e850;
      PyType_Ready(&DAT_0015e7c0);
      puVar24 = PTR_PyObject_SelfIter_0015ce60;
      _DAT_0015f550 = *(undefined8 *)(puVar7 + 0x90);
      _DAT_0015f568 = _DAT_0015f568 | 0x100;
      _DAT_0015f5c0 = PTR_PyGen_Type_0015ce88;
      _DAT_0015f598 = PTR_PyObject_SelfIter_0015ce60;
      DAT_00160790 = _DAT_0015f550;
      PyType_Ready(&DAT_0015f4c0);
      if (*(long *)PTR_PTR_0015f510 != 0) {
        FUN_0014c1e0(param_1,DAT_0015f5c8,DAT_00160bb8);
      }
      _DAT_0015ed30 = *(undefined8 *)(puVar7 + 0x90);
      _DAT_0015ed48 = _DAT_0015ed48 | 0x100;
      _DAT_0015eda0 = PTR_PyCoro_Type_0015cf60;
      DAT_00160790 = _DAT_0015ed30;
      PyType_Ready(&DAT_0015eca0);
      _DAT_0015eb90 = *(undefined8 *)(puVar7 + 0x90);
      _DAT_0015eba8 = _DAT_0015eba8 | 0x100;
      _DAT_0015ec00 = 0;
      _DAT_0015ebd8 = puVar24;
      DAT_00160790 = _DAT_0015eb90;
      PyType_Ready(&DAT_0015eb00);
      _DAT_0015e9f0 = *(undefined8 *)(puVar7 + 0x90);
      _DAT_0015ea60 = 0;
      _DAT_0015ea38 = puVar24;
      DAT_00160790 = _DAT_0015e9f0;
      *(undefined **)PTR_DAT_0015e9b0 = puVar24;
      _DAT_0015ea08 = _DAT_0015ea08 | 0x100;
      PyType_Ready(&DAT_0015e960);
      _DAT_0015f3b0 = *(undefined8 *)(puVar7 + 0x90);
      _DAT_0015f420 = PTR_PyAsyncGen_Type_0015cec8;
      DAT_00160790 = _DAT_0015f3b0;
      *(undefined **)(PTR_DAT_0015f370 + 8) = puVar24;
      _DAT_0015f3c8 = _DAT_0015f3c8 | 0x100;
      PyType_Ready(&DAT_0015f320);
      _DAT_0015f210 = *(undefined8 *)(puVar7 + 0x90);
      _DAT_0015f280 = 0;
      _DAT_0015f258 = puVar24;
      DAT_00160790 = _DAT_0015f210;
      *(undefined **)PTR_DAT_0015f1d0 = puVar24;
      _DAT_0015f228 = _DAT_0015f228 | 0x100;
      PyType_Ready(&DAT_0015f180);
      _DAT_0015f070 = *(undefined8 *)(puVar7 + 0x90);
      _DAT_0015f0e0 = 0;
      _DAT_0015f0b8 = puVar24;
      DAT_00160790 = _DAT_0015f070;
      *(undefined **)PTR_DAT_0015f030 = puVar24;
      _DAT_0015f088 = _DAT_0015f088 | 0x100;
      PyType_Ready(&DAT_0015efe0);
      DA
// ...[truncated at 6000 chars]


// ===== FUN_001491b0 @ 001491b0 body_bytes=4920 =====

/* WARNING: Type propagation algorithm not settling */

void FUN_001491b0(long param_1,int param_2,long *param_3,long *param_4)

{
  long lVar1;
  undefined8 uVar2;
  ulong ******ppppppuVar3;
  ulong *****pppppuVar4;
  ulong *****pppppuVar5;
  undefined *puVar6;
  ulong *******pppppppuVar7;
  ulong *******pppppppuVar8;
  long lVar9;
  ulong ******ppppppuVar10;
  ulong *******pppppppuVar11;
  ulong *******pppppppuVar12;
  int iVar13;
  ulong *puVar14;
  ulong ******ppppppuVar15;
  ulong *****pppppuVar16;
  int *piVar17;
  long lVar18;
  undefined8 *puVar19;
  long *plVar20;
  long lVar21;
  ulong *******pppppppuVar22;
  long in_FS_OFFSET;
  long local_d0;
  long local_c0;
  ulong *******local_b8;
  long local_a8;
  ulong *******local_78;
  ulong *******pppppppuStack_70;
  ulong *******local_68;
  ulong *******pppppppuStack_60;
  ulong *******local_58;
  ulong *******pppppppuStack_50;
  long local_40;
  
  lVar1 = *(long *)(param_1 + 0x10);
  iVar13 = param_2 + 1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (iVar13 < 3) {
    piVar17 = (int *)(lVar1 + 0x9c + (long)iVar13 * 0x18);
    *piVar17 = *piVar17 + 1;
    *(undefined4 *)(lVar1 + 0x9c) = 0;
    if (param_2 < 1) {
      local_d0 = (long)param_2;
      pppppppuVar12 = (ulong *******)(lVar1 + 0x70 + (local_d0 * 3 + 3) * 8);
    }
    else {
      *(undefined4 *)(lVar1 + 0xb4) = 0;
      if (param_2 == 1) {
        pppppppuVar22 = (ulong *******)(lVar1 + 0xa0);
        lVar21 = lVar1 + 0x88;
        lVar9 = *(long *)(lVar1 + 0x88);
        if (lVar9 == lVar21) {
          local_d0 = 1;
          *(long *)(lVar1 + 0x88) = lVar21;
          *(long *)(lVar1 + 0x90) = lVar21;
          pppppppuVar12 = pppppppuVar22;
          goto LAB_001492c1;
        }
        local_d0 = 1;
      }
      else {
        *(undefined4 *)(lVar1 + 0xcc) = 0;
        pppppppuVar22 = (ulong *******)(lVar1 + 0xc00000070);
        lVar9 = *(long *)(lVar1 + 0x88);
        local_d0 = (long)param_2;
        if (lVar9 == lVar1 + 0x88) goto LAB_00149b82;
      }
LAB_0014925a:
      lVar18 = lVar1 + 0x88;
      lVar21 = lVar1 + local_d0 * 0x18;
      uVar2 = *(undefined8 *)(lVar9 + 8);
      plVar20 = (long *)(*(ulong *)(lVar21 + 0x90) & 0xfffffffffffffffc);
      puVar19 = (undefined8 *)(*(ulong *)(lVar1 + 0x90) & 0xfffffffffffffffc);
      *plVar20 = lVar9;
      *(ulong *)(lVar9 + 8) = (ulong)((uint)uVar2 & 3) | (ulong)plVar20;
      *puVar19 = pppppppuVar22;
      *(ulong *)(lVar21 + 0x90) = (ulong)((uint)*(undefined8 *)(lVar21 + 0x90) & 3) | (ulong)puVar19
      ;
      *(long *)lVar18 = lVar18;
      *(long *)(lVar1 + 0x90) = lVar18;
      pppppppuVar12 = pppppppuVar22;
      if (param_2 != 1) goto LAB_00149b8e;
    }
LAB_001492c1:
    local_a8 = lVar1 + 0x70;
    pppppppuVar22 = (ulong *******)(local_a8 + ((long)iVar13 * 3 + 3) * 8);
  }
  else {
    local_d0 = (long)param_2;
    *(undefined4 *)(lVar1 + 0x9c) = 0;
    *(undefined4 *)(lVar1 + 0xb4) = 0;
    pppppppuVar22 = (ulong *******)(lVar1 + 0x70 + (local_d0 * 3 + 3) * 8);
    *(undefined4 *)(lVar1 + 0xcc) = 0;
    lVar9 = *(long *)(lVar1 + 0x88);
    if (lVar9 != lVar1 + 0x88) goto LAB_0014925a;
LAB_00149b82:
    local_d0 = (long)param_2;
    *(long *)(lVar1 + 0x88) = lVar1 + 0x88;
    *(long *)(lVar1 + 0x90) = lVar1 + 0x88;
LAB_00149b8e:
    lVar9 = lVar1 + 0xa0;
    lVar21 = *(long *)(lVar1 + 0xa0);
    pppppppuVar12 = pppppppuVar22;
    if (lVar9 == lVar21) {
      *(long *)(lVar1 + 0xa0) = lVar9;
      *(long *)(lVar1 + 0xa8) = lVar9;
      if (param_2 != 2) {
        lVar9 = lVar1 + 0xb8;
        lVar21 = *(long *)(lVar1 + 0xb8);
        if (lVar21 != lVar9) goto LAB_00149c3e;
        *(long *)(lVar1 + 0xb8) = lVar9;
        *(long *)(lVar1 + 0xc0) = lVar9;
        goto LAB_001492c1;
      }
    }
    else {
      lVar18 = lVar1 + local_d0 * 0x18;
      uVar2 = *(undefined8 *)(lVar21 + 8);
      plVar20 = (long *)(*(ulong *)(lVar18 + 0x90) & 0xfffffffffffffffc);
      puVar19 = (undefined8 *)(*(ulong *)(lVar1 + 0xa8) & 0xfffffffffffffffc);
      *plVar20 = lVar21;
      *(ulong *)(lVar21 + 8) = (ulong)((uint)uVar2 & 3) | (ulong)plVar20;
      *puVar19 = pppppppuVar22;
      *(ulong *)(lVar18 + 0x90) = (ulong)((uint)*(undefined8 *)(lVar18 + 0x90) & 3) | (ulong)puVar19
      ;
      *(long *)(lVar1 + 0xa0) = lVar9;
      *(long *)(lVar1 + 0xa8) = lVar9;
      if (param_2 != 2) {
        lVar9 = lVar1 + 0xb8;
        lVar21 = *(long *)(lVar1 + 0xb8);
        if (lVar21 == lVar9) {
          *(long *)(lVar1 + 0xb8) = lVar9;
          *(long *)(lVar1 + 0xc0) = lVar9;
        }
        else {
LAB_00149c3e:
          lVar18 = lVar1 + 0xb8;
          lVar9 = lVar1 + local_d0 * 0x18;
          uVar2 = *(undefined8 *)(lVar21 + 8);
          plVar20 = (long *)(*(ulong *)(lVar9 + 0x90) & 0xfffffffffffffffc);
          puVar19 = (undefined8 *)(*(ulong *)(lVar1 + 0xc0) & 0xfffffffffffffffc);
          *plVar20 = lVar21;
          *(ulong *)(lVar21 + 8) = (ulong)((uint)uVar2 & 3) | (ulong)plVar20;
          *puVar19 = pppppppuVar22;
          *(ulong *)(lVar9 + 0x90) =
               (ulong)((uint)*(undefined8 *)(lVar9 + 0x90) & 3) | (ulong)puVar19;
          *(long *)lVar18 = lVar18;
          *(long *)(lVar1 + 0xc0) = lVar18;
          if (param_2 == 2) goto LAB_001492cf;
        }
        goto LAB_001492c1;
      }
    }
  }
LAB_001492cf:
  pppppppuVar8 = *(ulong ********)(lVar1 + 0x88 + local_d0 * 0x18);
  if (pppppppuVar8 == pppppppuVar12) {
    pppppppuStack_70 = (ulong *******)&local_78;
  }
  else {
    pppppppuVar11 = pppppppuVar8;
    do {
      pppppppuVar11[1] =
           (ulong ******)((ulong)((uint)pppppppuVar11[1] & 1) | (long)pppppppuVar11[2] * 4 | 2);
      pppppppuVar11 = (ulong *******)*pppppppuVar11;
    } while (pppppppuVar11 != pppppppuVar12);
    do {
      (*(code *)pppppppuVar8[3][0x17])(pppppppuVar8 + 2,&LAB_00122b90,pppppppuVar8 + 2);
      pppppppuVar8 = (ulong *******)*pppppppuVar8;
    } while (pppppppuVar8 != pppppppuVar12);
    pppppppuVar8 = *(ulong ********)(lVar1 + 0x88 + loca
// ...[truncated at 6000 chars]

