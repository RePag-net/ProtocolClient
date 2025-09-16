/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: TProtokollClient.h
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
#include "HProtocolClient.h"
#include "OProtokollClient.h"
#include "TProtokollClient.h"
//-------------------------------------------------------------------------------------------------------------------------------------------
DWORD WINAPI thEintrag(void* pvParam)
{     
#ifndef HCORE
	BYTE ucVersuche = 4; COProtokollClient* vRePagClient; COTime zZeit;
	do{
		vRePagClient = COProtokollClientV(((STTHEintrag*)pvParam)->vmSpeicher, ((STTHEintrag*)pvParam)->pstAdminServer, ((STTHEintrag*)pvParam)->bit128Sitzung);

		zZeit.Now();
		vRePagClient->SchreibeZeit(&zZeit);
		vRePagClient->SchreibeStringA(&((STTHEintrag*)pvParam)->asIPClient, FT_SHORTSTR);
		vRePagClient->SchreibeStringA(&((STTHEintrag*)pvParam)->asEintrag, FT_SHORTSTR);

		if(vRePagClient->SendeAufgabe(CS_EINTRAGPROTOKOLL, CS_V1)){
			if(vRePagClient->Senden()){
				if(vRePagClient->Empfangen()){
					if(!vRePagClient->ucInfo) vRePagClient->Lese(&vRePagClient->ucInfo, BY_BYTE);
				}
			}
		}

		if(vRePagClient->ucInfo) ucVersuche--;
		else ucVersuche = 0;
		VMFreiV(vRePagClient);
	}
	while(ucVersuche);

	HANDLE hThread = ((STTHEintrag*)pvParam)->hThread;
	VMFrei(pvParam);
	CloseHandle(hThread);
#endif
	return NULL;
}
//-------------------------------------------------------------------------------------------------------------------------------------------