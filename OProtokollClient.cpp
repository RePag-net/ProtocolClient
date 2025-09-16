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
#include "HProtocolClient.h"
#include "OProtokollClient.h"
#include "TProtokollClient.h"
#pragma warning(disable : 4996)
//-------------------------------------------------------------------------------------------------------------------------------------------
//#define BY_COPROTOKOLLCLIENT 184
//-------------------------------------------------------------------------------------------------------------------------------------------
COProtokollClient* __vectorcall COProtokollClientV(VMEMORY vmSpeicher, STServer* pstProgServer, BIT128 bit128Sitzung)
{
	COProtokollClient* vProtokollClient = (COProtokollClient*)VMBlock(vmSpeicher, sizeof(COProtokollClient));
	vProtokollClient->COProtokollClientV(vmSpeicher, pstProgServer, bit128Sitzung);
	return vProtokollClient;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
	void __vectorcall frLogEintrag_Client(_In_ COProtokollClient* pRePagClient, _In_ STServer* pstAdminServer, _In_ const char* pcLogEintrag)
	{
		STTHEintrag* thstEintrag = (STTHEintrag*)VMBlock(sizeof(STTHEintrag));
		thstEintrag->vmSpeicher = pRePagClient->vmSpeicher;
		thstEintrag->pstAdminServer = pstAdminServer;
		MemCopy(thstEintrag->bit128Sitzung, pRePagClient->bit128Sitzung, BY_BIT128);
		thstEintrag->asEintrag = pcLogEintrag;
		thstEintrag->asIPClient = pRePagClient->pstProgServer->asIPClient;
		thstEintrag->hThread = CreateThread(NULL, 0, thEintrag, thstEintrag, CREATE_SUSPENDED, NULL);
		SetThreadPriority(thstEintrag->hThread, THREAD_PRIORITY_ABOVE_NORMAL);
		ResumeThread(thstEintrag->hThread);
	}
	//-------------------------------------------------------------------------------------------------------------------------------------------
	void __vectorcall FehlerEintrag(_In_ COProtokollClient* pRePagClient, _In_ STServer* pstAdminServer, _In_ const char* pcFehlerText)
	{
		char c11Fehlercode[11]; COStringA asEintrag(pcFehlerText); asEintrag += " /Fehlercode: ";
		switch(pRePagClient->ucInfo){
			case DB_KEINSUCHPARAM: asEintrag += "Keine Suchparameter"; break;
			case DB_KEINEANDERUNG: asEintrag += "Keine Änderung"; break;
			case DB_DATENFEHLER: asEintrag += "Datenfehler"; break;
			case DB_GEANDERTEDATEN:	asEintrag += "Zwischenzeitlich geänderte Daten"; break;
			case DB_DATEIFEHLER: asEintrag += "Dateifehler"; break;
			case DB_KEINEDATEN:	asEintrag += "Keine Daten"; break;
			default: asEintrag += ULONGtoCHAR(c11Fehlercode, pRePagClient->ucInfo);
		}
		frLogEintrag_Client(pRePagClient, pstAdminServer, asEintrag.c_Str());
	}
	//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokollClient::COProtokollClientV(VMEMORY vmSpeicherA, STServer* pstProgServerA, BIT128 bit128SitzungA)
{
	COProtokollV(vmSpeicherA);
	pstProgServer = pstProgServerA;
	MemCopy(bit128Sitzung, bit128SitzungA, BY_BIT128);
	ulBytes = 0;
	vbSende_Plain = VMBlock(vmSpeicherA, SV_PAKETGROSSE);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
VMEMORY __vectorcall COProtokollClient::COFreiV(void)
{
	if(scSocket) shutdown(scSocket, SD_BOTH);
#ifndef HCORE
	VMFrei(vmSpeicher, vbProgInternA);
#endif
	return ((COProtokoll*)this)->COFreiV();
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COProtokollClient::SendeAufgabe_Server_1(_In_ USHORT usAufgabe, _In_ USHORT usVersion)
{
	char cWiederholung = 0;	int iKeepAlive = 128; LINGER lingerWarten; lingerWarten.l_onoff = TRUE; lingerWarten.l_linger = CS_LINGERWARTEN; int iTimeOut = 1000;
	int iBuffer_Snd = SV_SENDRECVBUFFER * 10; int iBuffer_Rcv = SV_SENDRECVBUFFER * 100;

	if(!pstProgServer->stSockaddrIV6_1.vbSockaddr) goto IPVersion_4;

	do{
		scSocket = WSASocket(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
		if(scSocket == INVALID_SOCKET){ ucInfo = 220; return false; }

		setsockopt(scSocket, SOL_SOCKET, SO_SNDBUF, (char*)&iBuffer_Snd, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVBUF, (char*)&iBuffer_Rcv, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_KEEPALIVE, (char*)&iKeepAlive, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_LINGER, (char*)&lingerWarten, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_SNDTIMEO, (char*)&iTimeOut, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVTIMEO, (char*)&iTimeOut, BY_INT);

		if(connect(scSocket, (LPSOCKADDR)pstProgServer->stSockaddrIV6_1.vbSockaddr, pstProgServer->stSockaddrIV6_1.ulLange) == SOCKET_ERROR){
			closesocket(scSocket);
			if(++cWiederholung == 3){ scSocket = NULL; ucInfo = PF_KEINEVERBINDUNG; return false; }
		}
		else{
#ifndef HCORE
			MemCopy(bit128Core_Client, pstProgServer->bit128Core_1, BY_BIT128); break;	}
#else
			ap16AES_CryptKeys = pstProgServer->av16AES_CryptKeys; break; }
#endif
	}
	while(true);

	bIPV6 = true;
	return Kopf(usAufgabe, usVersion);

IPVersion_4:
	do{
		scSocket = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
		if(scSocket == INVALID_SOCKET){ ucInfo = 220; return false; }

		setsockopt(scSocket, SOL_SOCKET, SO_SNDBUF, (char*)&iBuffer_Snd, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVBUF, (char*)&iBuffer_Rcv, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_KEEPALIVE, (char*)&iKeepAlive, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_LINGER, (char*)&lingerWarten, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_SNDTIMEO, (char*)&iTimeOut, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVTIMEO, (char*)&iTimeOut, BY_INT);

		if(connect(scSocket, (LPSOCKADDR)pstProgServer->stSockaddrIV4_1.vbSockaddr, pstProgServer->stSockaddrIV4_1.ulLange) == SOCKET_ERROR){
			closesocket(scSocket);
			if(++cWiederholung == 3){ scSocket = NULL; ucInfo = PF_KEINEVERBINDUNG; return false; }
		}
		else{
#ifndef HCORE
			MemCopy(bit128Core_Client, pstProgServer->bit128Core_1, BY_BIT128); break;	}
#else
			ap16AES_CryptKeys = pstProgServer->av16AES_CryptKeys; break; }
#endif
	}
	while(true);

	bIPV6 = false;
	return Kopf(usAufgabe, usVersion);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COProtokollClient::SendeAufgabe_Server_2(_In_ USHORT usAufgabe, _In_ USHORT usVersion)
{
	char cWiederholung = 0;	int iKeepAlive = 128; LINGER lingerWarten; lingerWarten.l_onoff = TRUE; lingerWarten.l_linger = CS_LINGERWARTEN; int iTimeOut = 1000;
	int iBuffer_Snd = SV_SENDRECVBUFFER * 10; int iBuffer_Rcv = SV_SENDRECVBUFFER * 100;

	if(!pstProgServer->stSockaddrIV6_2.vbSockaddr) goto IPVersion_4;

	do{
		scSocket = WSASocket(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
		if(scSocket == INVALID_SOCKET){ ucInfo = 220; return false; }

		setsockopt(scSocket, SOL_SOCKET, SO_SNDBUF, (char*)&iBuffer_Snd, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVBUF, (char*)&iBuffer_Rcv, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_KEEPALIVE, (char*)&iKeepAlive, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_LINGER, (char*)&lingerWarten, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_SNDTIMEO, (char*)&iTimeOut, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVTIMEO, (char*)&iTimeOut, BY_INT);

		if(connect(scSocket, (LPSOCKADDR)pstProgServer->stSockaddrIV6_2.vbSockaddr, pstProgServer->stSockaddrIV6_2.ulLange) == SOCKET_ERROR){
			closesocket(scSocket);
			if(++cWiederholung == 3){ scSocket = NULL; ucInfo = PF_KEINEVERBINDUNG; return false; }
		}
		else{
#ifndef HCORE
			MemCopy(bit128Core_Client, pstProgServer->bit128Core_2, BY_BIT128); break; }
#else
			ap16AES_CryptKeys = pstProgServer->av16AES_CryptKeys; break; }
#endif
	}
	while(true);

	bIPV6 = true;
	return Kopf(usAufgabe, usVersion);

IPVersion_4:

	do{
		scSocket = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
		if(scSocket == INVALID_SOCKET){ ucInfo = 220; return false; }

		setsockopt(scSocket, SOL_SOCKET, SO_SNDBUF, (char*)&iBuffer_Snd, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVBUF, (char*)&iBuffer_Rcv, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_KEEPALIVE, (char*)&iKeepAlive, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_LINGER, (char*)&lingerWarten, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_SNDTIMEO, (char*)&iTimeOut, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVTIMEO, (char*)&iTimeOut, BY_INT);

		if(connect(scSocket, (LPSOCKADDR)pstProgServer->stSockaddrIV4_2.vbSockaddr, pstProgServer->stSockaddrIV4_2.ulLange) == SOCKET_ERROR){
			closesocket(scSocket);
			if(++cWiederholung == 3){ scSocket = NULL; ucInfo = PF_KEINEVERBINDUNG; return false; }
		}
		else{
#ifndef HCORE
			MemCopy(bit128Core_Client, pstProgServer->bit128Core_2, BY_BIT128); break; }
#else
			ap16AES_CryptKeys = pstProgServer->av16AES_CryptKeys; break; }
#endif
	}
	while(true);

	bIPV6 = false;
	return Kopf(usAufgabe, usVersion);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COProtokollClient::SendeAufgabe(_In_ USHORT usAufgabe, _In_ USHORT usVersion)
{
	char cWiederholung = 0;	int iKeepAlive = 128; LINGER lingerWarten; lingerWarten.l_onoff = TRUE; lingerWarten.l_linger = CS_LINGERWARTEN; int iTimeOut = 1000;
	int iBuffer_Snd = SV_SENDRECVBUFFER * 10; int iBuffer_Rcv = SV_SENDRECVBUFFER * 100;

	STSockAdresse stSockAdresse;
#ifndef HCORE
	TryEnterCriticalSection(&pstProgServer->csServer);
	if(!pstProgServer->bServer_2){
		if(pstProgServer->stSockaddrIV6_1.vbSockaddr) stSockAdresse = pstProgServer->stSockaddrIV6_1;
		else{	LeaveCriticalSection(&pstProgServer->csServer); goto IPVersion_4; }
	}
	else{
		if(pstProgServer->stSockaddrIV6_2.vbSockaddr) stSockAdresse = pstProgServer->stSockaddrIV6_2;
		else{	LeaveCriticalSection(&pstProgServer->csServer); goto IPVersion_4;	}
	}
	LeaveCriticalSection(&pstProgServer->csServer);
#else
	if(!pstProgServer->stSockaddrIV6_1.vbSockaddr) goto IPVersion_4;
	else stSockAdresse = pstProgServer->stSockaddrIV6_1;
#endif

	do{
		scSocket = WSASocket(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
		if(scSocket == INVALID_SOCKET){ scSocket = INVALID_SOCKET; ucInfo = 220; return false; }

		setsockopt(scSocket, SOL_SOCKET, SO_SNDBUF, (char*)&iBuffer_Snd, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVBUF, (char*)&iBuffer_Rcv, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_KEEPALIVE, (char*)&iKeepAlive, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_LINGER, (char*)&lingerWarten, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_SNDTIMEO, (char*)&iTimeOut, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVTIMEO, (char*)&iTimeOut, BY_INT);

		if(connect(scSocket, (LPSOCKADDR)stSockAdresse.vbSockaddr, stSockAdresse.ulLange) == SOCKET_ERROR){
			closesocket(scSocket);
#ifndef HCORE
			EnterCriticalSection(&pstProgServer->csServer);
			if(!pstProgServer->bServer_2){
				pstProgServer->bServer_2 = true;
				stSockAdresse = pstProgServer->stSockaddrIV6_2;
			}
			else{
				pstProgServer->bServer_2 = false;
				stSockAdresse = pstProgServer->stSockaddrIV6_1;
			}
			LeaveCriticalSection(&pstProgServer->csServer);
#endif
			if(++cWiederholung == 6){ scSocket = NULL; ucInfo = PF_KEINEVERBINDUNG; return false; }
		}
		else{
#ifndef HCORE
			TryEnterCriticalSection(&pstProgServer->csServer);
			if(!pstProgServer->bServer_2) MemCopy(bit128Core_Client, pstProgServer->bit128Core_1, BY_BIT128);
			else MemCopy(bit128Core_Client, pstProgServer->bit128Core_2, BY_BIT128);
			LeaveCriticalSection(&pstProgServer->csServer);
			break;
#else
			ap16AES_CryptKeys = pstProgServer->av16AES_CryptKeys; break;
#endif
		}
	}
	while(true);
	
	bIPV6 = true;
	return Kopf(usAufgabe, usVersion);

IPVersion_4:

	do{
		scSocket = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
		if(scSocket == INVALID_SOCKET){ ucInfo = 220; return false; }

		setsockopt(scSocket, SOL_SOCKET, SO_SNDBUF, (char*)&iBuffer_Snd, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVBUF, (char*)&iBuffer_Rcv, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_KEEPALIVE, (char*)&iKeepAlive, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_LINGER, (char*)&lingerWarten, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_SNDTIMEO, (char*)&iTimeOut, BY_INT);
		setsockopt(scSocket, SOL_SOCKET, SO_RCVTIMEO, (char*)&iTimeOut, BY_INT);

#ifndef HCORE
		TryEnterCriticalSection(&pstProgServer->csServer);
		stSockAdresse = pstProgServer->stSockaddrIV4_1;
		LeaveCriticalSection(&pstProgServer->csServer);
#else
		stSockAdresse = pstProgServer->stSockaddrIV4_1;
#endif

		if(connect(scSocket, (LPSOCKADDR)stSockAdresse.vbSockaddr, stSockAdresse.ulLange) == SOCKET_ERROR){
			closesocket(scSocket);
#ifndef HCORE
			EnterCriticalSection(&pstProgServer->csServer);
			if(!pstProgServer->bServer_2){ pstProgServer->bServer_2 = true;	stSockAdresse = pstProgServer->stSockaddrIV4_2; }
			else{ pstProgServer->bServer_2 = false;	stSockAdresse = pstProgServer->stSockaddrIV4_1; }
			LeaveCriticalSection(&pstProgServer->csServer);
#endif
			if(++cWiederholung == 6){ scSocket = NULL; ucInfo = PF_KEINEVERBINDUNG; return false; }
		}
		else{
#ifndef HCORE
			TryEnterCriticalSection(&pstProgServer->csServer);
			if(!pstProgServer->bServer_2) MemCopy(bit128Core_Client, pstProgServer->bit128Core_1, BY_BIT128);
			else MemCopy(bit128Core_Client, pstProgServer->bit128Core_2, BY_BIT128);
			LeaveCriticalSection(&pstProgServer->csServer);
			break;
#else
			ap16AES_CryptKeys = pstProgServer->av16AES_CryptKeys; break;
#endif
		}
	}
	while(true);

	bIPV6 = false;
	return Kopf(usAufgabe, usVersion);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COProtokollClient::Kopf(_In_ USHORT usAufgabe, _In_ USHORT usVersion)
{
	char c45Befehl[45];

	stSchlussel_Klein.stSchlussel.ucVerfahren = (BYTE)ZufallZahl(50, 69);

	STSchlusselFeile stSchlusselFeile = {0};
	stSchlusselFeile.pstSchlussel = &stSchlussel_Klein.stSchlussel;
	stSchlusselFeile.llZufall = 1853855280969527491;
	stSchlusselFeile.vzDatum = COTimeV(vmSpeicher, "11.12.2004");
	stSchlusselFeile.pstSchlussel->vbSchlussel = VMBlock(vmSpeicher, 16);
	ErstellSchlussel(stSchlusselFeile);
	VMFreiVS(stSchlusselFeile.vzDatum);

	*(PUSHORT)&c45Befehl[0] = usVersion;
	MemCopy(&c45Befehl[2], bit128Sitzung, BY_BIT128);
	*(PUSHORT)&c45Befehl[18] = usAufgabe;

#ifndef HCORE
	BIT128 bit128SelfCoreNumber;
	((FnSelfCoreNumber*)vbProgInternA)[FN_SELFCORENUMBER](bit128SelfCoreNumber);
	MemCopy(&c45Befehl[20], bit128SelfCoreNumber, BY_BIT128);
#else
	MemCopy(&c45Befehl[20], pstProgServer->bit128Core_1, BY_BIT128); // beachte die Umkehr
#endif

	ULONG ulBytes_Crypt;
	if(ulBytes > SV_PAKETGROSSE) ulBytes_Crypt = ulBytes;
	else{
		if(ulBytes % 16){ ulBytes_Crypt = ulBytes / 16;	ulBytes_Crypt++; ulBytes_Crypt *= 16; ulBytes_Crypt += 16; }
		else if(ulBytes) ulBytes_Crypt = ulBytes + 16;
		else ulBytes_Crypt = 32;
	}

	MemCopy(&c45Befehl[36], &ulBytes_Crypt, BY_ULONG);
	c45Befehl[40] = stSchlussel_Klein.stSchlussel.ucVerfahren;
	Codiere(true, c45Befehl, 40);
	long lKontrolle = stSchlussel_Klein.lKontrolle;
	Codiere(true, (char*)&lKontrolle, BY_LONG);

	MemCopy(&c45Befehl[41], &lKontrolle, BY_LONG);

	KeyEncrypt((PBYTE)&c45Befehl[9], (PBYTE)c45Befehl, 45);

	WSABUF wsaAufgabe; wsaAufgabe.buf = c45Befehl; wsaAufgabe.len = 45;
	if(WSASenden_Overlapped(wsaAufgabe)){ VMFrei(stSchlusselFeile.pstSchlussel->vbSchlussel); ucInfo = 222; return false; }
	else return true;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
unsigned long __vectorcall COProtokollClient::Empfangen(void)
{
	char c4Bytes[4]; WSABUF wsaBytes; wsaBytes.buf = c4Bytes; wsaBytes.len = BY_ULONG;
	if(!WSAEmpfangen_Overlapped(wsaBytes)){
		Codiere(false, MemCopy(&ulBytes, c4Bytes, BY_ULONG), BY_ULONG);

		EmpfangeSendung();
		if(pstTransferData && pstTransferData->bAbbruch){ ucInfo = PF_ABBRUCH; return 1; }
		return ulBytes;
	}
	else{ ucInfo = 223; return 1; }
}
//-------------------------------------------------------------------------------------------------------------------------------------------
unsigned long __vectorcall COProtokollClient::NurEmpfangen(void)
{
	if(BenutzerKontrolle()){
		char c4Bytes[4]; WSABUF wsaBytes; wsaBytes.buf = c4Bytes; wsaBytes.len = BY_ULONG;
		if(!WSAEmpfangen_Overlapped(wsaBytes)){
			Codiere(false, (VMBLOCK)MemCopy(&ulBytes, c4Bytes, BY_ULONG), BY_ULONG);

			EmpfangeSendung();
			if(pstTransferData && pstTransferData->bAbbruch){ ucInfo = PF_ABBRUCH; return 1; }
			return ulBytes;
		}
		else{ ucInfo = 223; return 1; }
	}
	else return 1;
}
//---------------------------------------------------------------------------------------------------------------------------------------------
bool __vectorcall COProtokollClient::Senden(void)
{
	if(!BenutzerKontrolle()) return false;
	SendeSendung();
	if(pstTransferData && pstTransferData->bAbbruch){ ucInfo = PF_ABBRUCH; return false; }
	return true;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
inline bool __vectorcall COProtokollClient::BenutzerKontrolle(void)
{
	char c2Kontrolle[2]; WSABUF wsaBenutzerKontrolle; wsaBenutzerKontrolle.len = 2; wsaBenutzerKontrolle.buf = c2Kontrolle;
	if(WSAEmpfangen_Overlapped(wsaBenutzerKontrolle)){ ucInfo = 226; return false; }
	else{
		if((char)c2Kontrolle[0] == -1){
			if(c2Kontrolle[1] != NULL){
				ucInfo = c2Kontrolle[1];
				return false;
			}
			else{ ucInfo = 227; return false; }
		}
		else return true;
	}
}
//---------------------------------------------------------------------------------------------------------------------------------------------