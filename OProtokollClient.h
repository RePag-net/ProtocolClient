/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: OProtokollClient.h
For more information see https://github.com/RePag-net/ProtocolClient

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files(the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and /or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions :

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
******************************************************************************/
#pragma once
#include "OProtokoll.h"
//---------------------------------------------------------------------------
class  COProtokollClient : public COProtokoll
{
  friend void __vectorcall frLogEintrag_Client(COProtokollClient* pRePagClient, STServer* pstAdminServer, const char* pcLogEintrag);

private:
  inline bool __vectorcall BenutzerKontrolle(void);	
  inline bool __vectorcall Kopf(_In_ USHORT usAufgabe, _In_ USHORT usVersion);

protected:
  STServer* pstProgServer;

public:    
	void __vectorcall COProtokollClientV(VMEMORY vmSpeicherA, STServer* pstProgServerA, BIT128 bit128SitzungA);
	VMEMORY __vectorcall COFreiV(void);
  bool __vectorcall SendeAufgabe(USHORT usAufgabe, USHORT usVersion);
  bool __vectorcall SendeAufgabe_Server_1(USHORT usAufgabe, USHORT usVersion);
  bool __vectorcall SendeAufgabe_Server_2(USHORT usAufgabe, USHORT usVersion);
  bool __vectorcall Senden(void);
  unsigned long __vectorcall Empfangen(void);
  unsigned long __vectorcall NurEmpfangen(void);
  bool bIPV6;

};
//---------------------------------------------------------------------------
COProtokollClient* __vectorcall COProtokollClientV(VMEMORY vmSpeicher, STServer* pstProgServer, BIT128 bit128Sitzung);
void __vectorcall FehlerEintrag(_In_ COProtokollClient* pRePagClient, _In_ STServer* pstAdminServer, _In_ const char* pcFehlerText);