#pragma once
#include <Windows.h>

//Define some structs we'll need
typedef struct _PROCESS_BASIC_INFORMATION {
	PVOID Reserved1;
	PVOID PebBaseAddress;
	PVOID Reserved2[2];
	ULONG_PTR UniqueProcessId;
	PVOID Reserved3;
} PROCESS_BASIC_INFORMATION;

typedef struct _PROCESS_BASIC_INFORMATION64
{
	NTSTATUS	ExitStatus;
	ULONG		Reserved0;
	ULONG64		PebBaseAddress;
	ULONG64		AffinityMask;
	LONG		BasePriority;
	ULONG		Reserved1;
	ULONG64		uUniqueProcessId;
	ULONG64		uInheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION64, * PPROCESS_BASIC_INFORMATION64;

typedef struct _PEBStub64 {  //Define the first 18h bytes of the PEB to make it easy to use.
	UCHAR InheritedAddrSpace;		//0x0
	UCHAR ReadImageFileExecOpt;		//0x1
	UCHAR BeingDebugged;			//0x2
	UCHAR BitField;					//0x3
	UCHAR Padding;					//0x4-0x7
	ULONGLONG Mutant;					//0x8-0xF
	ULONGLONG ImageBaseAddress;			//0x10-0x18
} PEBStub64, * pPEBStub64;

//And set up function pointers for some native APIs
NTSTATUS(*NtQueryInformationProcess)(HANDLE ProcessHandle, DWORD ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength);