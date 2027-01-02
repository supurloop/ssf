/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnand_upper.h                                                                               */
/* ssffs.c built with ssfnand as its port, unchanged (NAND plan N06).                            */
/* The port macros are set here, before the module sees its options.                             */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2026 Supurloop Software LLC                                                         */
/*                                                                                               */
/* Redistribution and use in source and binary forms, with or without modification, are          */
/* permitted provided that the following conditions are met:                                     */
/*                                                                                               */
/* 1. Redistributions of source code must retain the above copyright notice, this list of        */
/* conditions and the following disclaimer.                                                      */
/* 2. Redistributions in binary form must reproduce the above copyright notice, this list of     */
/* conditions and the following disclaimer in the documentation and/or other materials provided  */
/* with the distribution.                                                                        */
/* 3. Neither the name of the copyright holder nor the names of its contributors may be used to  */
/* endorse or promote products derived from this software without specific prior written         */
/* permission.                                                                                   */
/*                                                                                               */
/* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS   */
/* OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF               */
/* MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE    */
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL      */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_NAND_UPPER_H_INCLUDE
#define SSF_NAND_UPPER_H_INCLUDE

/* --------------------------------------------------------------------------------------------- */
/* On ssfnand a sector takes one page for each program of up to a page's payload, and two pages  */
/* of its block are the layer's. The volumes of the test are built to fit: ssffs programs a      */
/* payload at a time and no more programs in a sector than its block has pages left, ssffsr a    */
/* whole record. The device has 32 pages of 512 bytes a block under the 4 KB sectors that the    */
/* build sets, else 64 of 2 KB.                                                                  */
/* --------------------------------------------------------------------------------------------- */
#if defined(SSF_FSR_SECTOR_SIZE) && (SSF_FSR_SECTOR_SIZE <= 4096u)
#define SSF_NAND_UPPER_PAGE (512u)
#define SSF_NAND_UPPER_PAGES (32u)
#define SSF_NAND_UPPER_RECORD (1024u)  /* The longest record of the test, and its header and tail */
#else
#define SSF_NAND_UPPER_PAGE (2048u)
#define SSF_NAND_UPPER_PAGES (64u)
#define SSF_NAND_UPPER_RECORD (1984u)
#endif
#ifndef SSF_FS_WORK_BUF_SIZE
#define SSF_FS_WORK_BUF_SIZE (SSF_NAND_UPPER_PAGE - 32u)
#endif
#ifndef SSF_FS_SECTOR_PROGRAMS
#define SSF_FS_SECTOR_PROGRAMS (SSF_NAND_UPPER_PAGES - 2u)
#endif
#ifndef SSF_FSR_WORK_BUF_SIZE
#define SSF_FSR_WORK_BUF_SIZE (SSF_NAND_UPPER_RECORD + 64u)
#endif
/* The test's volume holds 5 files and has the default file limit, whatever the build's: a      */
/* block's pages are too few programs for the directory of thousands of files. In sectors under  */
/* 4 KB, which only build here (the test's files need 4 KB), the directory of 5 is what fits     */
#undef SSF_FS_MAX_FILES
#if defined(SSF_FS_SECTOR_SIZE) && (SSF_FS_SECTOR_SIZE < 4096u)
#define SSF_FS_MAX_FILES (5u)
#else
#define SSF_FS_MAX_FILES (32u)
#endif

#endif /* SSF_NAND_UPPER_H_INCLUDE */
