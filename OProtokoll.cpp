/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: OProtokoll.cpp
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
#include "OProtokoll.h"
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::COProtokollV(VMEMORY vmSpeicherA)
{
	vmSpeicher = vmSpeicherA;
	ucInfo = 0;
	ulPosition = ulPaket = 0;
	vbEmpfang_Decypt = nullptr;
	vlstPaket_Plain = nullptr;
	vpstPakete_Crypt = nullptr;
	ap16AES_CryptKeys = nullptr;

	pstTransferData = nullptr;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
VMEMORY __vectorcall COProtokoll::COFreiV(void)
{
	if(scSocket) closesocket(scSocket);
	if(vbSende_Plain) VMFrei(vmSpeicher, vbSende_Plain);
	if(vbEmpfang_Decypt) VMFrei(vmSpeicher, vbEmpfang_Decypt);
	if(vpstPakete_Crypt){	
		if(vpstPakete_Crypt[ulPaket]) VMFrei(vmSpeicher, vpstPakete_Crypt[ulPaket]->vbDaten);
		VMFrei(vmSpeicher, vpstPakete_Crypt[ulPaket]);
		VMFrei(vmSpeicher, vpstPakete_Crypt); 
	}
	VMFrei(vmSpeicher, stSchlussel_Klein.stSchlussel.vbSchlussel);
	return vmSpeicher;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
VMBLOCK __vectorcall COProtokoll::Codiere(bool bVerschlusseln, void* pvDaten, unsigned short usMenge)
{
	stSchlussel_Klein.bVerschlusseln = bVerschlusseln;
	stSchlussel_Klein.usBytes = usMenge;
	stSchlussel_Klein.pcDaten = (char*)pvDaten;
	return Codieren(stSchlussel_Klein);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::Lese(void* pvDaten, unsigned long ulByte)
{
	if(!ulByte) return;
	if(ulByte > ulBytes){	ucInfo = 217; return; }
	if(vpstPakete_Crypt){
		if(SV_PAKETGROSSE >= ulPosition + ulByte){ 
			MemCopy((char*)pvDaten, &vpstPakete_Crypt[ulPaket]->vbDaten[ulPosition], ulByte);
		}
		else{
			ULONG ulDifferenz; ULONG ulDatenPosition = 0;
			do{
				ulDifferenz = SV_PAKETGROSSE - ulPosition;
				MemCopy(&((char*)pvDaten)[ulDatenPosition], &vpstPakete_Crypt[ulPaket]->vbDaten[ulPosition], ulDifferenz);
				VMFrei(vmSpeicher, vpstPakete_Crypt[ulPaket]->vbDaten); vpstPakete_Crypt[ulPaket]->vbDaten = nullptr;
				VMFrei(vmSpeicher, vpstPakete_Crypt[ulPaket]); vpstPakete_Crypt[ulPaket] = nullptr;
				ulPosition = 0; ulPaket++;
				ulByte -= ulDifferenz;
				ulDatenPosition += ulDifferenz;
				ulBytes -= ulDifferenz;
			}
			while(SV_PAKETGROSSE <= ulByte);

			if(ulByte) MemCopy(&((char*)pvDaten)[ulDatenPosition], vpstPakete_Crypt[ulPaket]->vbDaten, ulByte);
		}
	}
	else MemCopy(pvDaten, &vbEmpfang_Decypt[ulPosition], ulByte);
	ulPosition += ulByte; ulBytes -= ulByte;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::LeseStringA(COStringA* pasStringA, unsigned char ucFeldtyp)
{
	if(ucFeldtyp == FT_SHORTSTR){ BYTE ucByte;
		Lese(&ucByte, BY_BYTE);
		pasStringA->SetLength(ucByte);
		Lese(pasStringA->c_Str(), ucByte);
	}
	else if(ucFeldtyp == FT_MEMOSTR){ USHORT usByte;
		Lese(&usByte, BY_USHORT);
		pasStringA->SetLength(usByte);
		Lese(pasStringA->c_Str(), usByte);
	}
	else if(ucFeldtyp == FT_LONGSTR){ ULONG ulByte;
		Lese(&ulByte, BY_ULONG);
		pasStringA->SetLength(ulByte);
		Lese(pasStringA->c_Str(), ulByte);
	}
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::LeseKomma4(COComma4* pk4Zahl)
{
	char ck4Zahl[6];
	Lese(ck4Zahl, 6);
	pk4Zahl->Write(ck4Zahl);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::LeseKomma4_80(COComma4_80* pk4gZahl)
{
	char ck4Zahl[10];
	Lese(ck4Zahl, 10);
	pk4gZahl->Write(ck4Zahl);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::LeseZeit(COTime* pzZeit)
{
	char c8Zeit[8];
	Lese(c8Zeit, 8);
	pzZeit->Write(c8Zeit);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::LeseStream(COStream* psmDaten)
{
	ULONG ulByte = ulBytes;
	VMBLOCK vbDaten = VMBlock(ulByte);
	Lese(vbDaten, ulByte);
	psmDaten->Write(vbDaten, ulByte);
	VMFrei(vbDaten);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::Schreibe(void* pvDaten, unsigned long ulByte)
{
	if(!ulByte) return;
	if(SV_PAKETGROSSE >= ulPosition + ulByte) MemCopy(&vbSende_Plain[ulPosition], pvDaten, ulByte);
	else{
		ULONG ulDifferenz; ULONG ulDatenPosition = 0;
		do{
			ulDifferenz = SV_PAKETGROSSE - ulPosition;
			MemCopy(&vbSende_Plain[ulPosition], &((char*)pvDaten)[ulDatenPosition], ulDifferenz);
			ulBytes += ulDifferenz;
			ulByte -= ulDifferenz;
			ulDatenPosition += ulDifferenz;

			if(!vlstPaket_Plain){ vlstPaket_Plain = COListV(vmSpeicher, false); }
#ifndef _64bit
			STPaket* vstPaket = (STPaket*)VMBlockS(vmSpeicher, 8);
#else
			STPaket* vstPaket = (STPaket*)VMBlockS(vmSpeicher, 12);
#endif
			vstPaket->ulNummer = vlstPaket_Plain->Number();
			vstPaket->vbDaten = vbSende_Plain;
			vlstPaket_Plain->ToEnd(vstPaket);

			vbSende_Plain = VMBlockS(vmSpeicher, SV_PAKETGROSSE + SV_PAKETOFFSET); ulPosition = 0;
		}
		while(SV_PAKETGROSSE <= ulByte);

		MemCopy(vbSende_Plain, &((char*)pvDaten)[ulDatenPosition], ulByte);
	}
	ulPosition += ulByte;
	ulBytes += ulByte;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::SchreibeStringA(COStringA* pasStringA, unsigned char ucFeldtyp)
{
	if(ucFeldtyp == FT_SHORTSTR){
		BYTE ucByte;
		ucByte = (BYTE)pasStringA->Length();
		Schreibe(&ucByte, BY_BYTE);
		Schreibe(pasStringA->c_Str(), ucByte);
	}
	else if(ucFeldtyp == FT_MEMOSTR){
		USHORT usByte;
		usByte = (USHORT)pasStringA->Length();
		Schreibe(&usByte, BY_USHORT);
		Schreibe(pasStringA->c_Str(), usByte);
	}
	else if(ucFeldtyp == FT_LONGSTR){
		ULONG ulByte;
		ulByte = pasStringA->Length();
		Schreibe(&ulByte, BY_ULONG);
		Schreibe(pasStringA->c_Str(), ulByte);
	}
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::SchreibeKomma4(COComma4* pk4Zahl)
{
	char ck4Zahl[6];
	pk4Zahl->Read(ck4Zahl);
	Schreibe(ck4Zahl, 6);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::SchreibeKomma4_80(COComma4_80* pk4gZahl)
{
	char ck4Zahl[10];
	pk4gZahl->Read(ck4Zahl);
	Schreibe(ck4Zahl, 10);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::SchreibeZeit(COTime* pzZeit)
{
	char c8Zeit[8];
	pzZeit->Read(c8Zeit);
	Schreibe(c8Zeit, 8);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::SchreibeStream(COStream* psmDaten)
{
	VMBLOCK vbDaten;
	psmDaten->Data(vbDaten);
	Schreibe(vbDaten, psmDaten->Bytes());
	VMFrei(vbDaten);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::SendeSendung(void)
{
	WSABUF wsaBuffer; char cWSABuffer[SV_PAKETGROSSECRYPT + 4]; wsaBuffer.buf = cWSABuffer;

	if(ulBytes >= SV_PAKETGROSSE){
		ULONG ulPaket = 0, ulDatenPakete = ulBytes / SV_PAKETGROSSE, ulBytes_Crypt = SV_PAKETGROSSE; USHORT usRest = ulBytes % SV_PAKETGROSSE;
#ifndef _64bit
		if(usRest > 0) vpstPakete_Crypt = (STPaket**)VMBlock(vmSpeicher, (ulDatenPakete + 1) * 4);
#else
		if(usRest > 0) vpstPakete_Crypt = (STPaket**)VMBlock(vmSpeicher, (ulDatenPakete + 1) * 8);
#endif
		else{
#ifndef _64bit
			vpstPakete_Crypt = (STPaket**)VMBlock(vmSpeicher, ulDatenPakete * 4);
			STPaket* vstPaket = (STPaket*)VMBlock(vmSpeicher, 8);
#else
			vpstPakete_Crypt = (STPaket**)VMBlock(vmSpeicher, ulDatenPakete * 8);
			STPaket* vstPaket = (STPaket*)VMBlock(vmSpeicher, 12);
#endif
			vstPaket->ulNummer = vlstPaket_Plain->Number();
			vstPaket->vbDaten = vbSende_Plain;
			vlstPaket_Plain->ToEnd(vstPaket);
		}

		void* pvIterator = vlstPaket_Plain->IteratorToBegin();
		while(pvIterator){
#ifndef _64bit
			vpstPakete_Crypt[ulPaket] = (STPaket*)VMBlockS(vmSpeicher, 8);
#else
			vpstPakete_Crypt[ulPaket] = (STPaket*)VMBlockS(vmSpeicher, 12);
#endif
			vpstPakete_Crypt[ulPaket]->ulNummer = ((STPaket*)vlstPaket_Plain->Element(pvIterator))->ulNummer;
			ulBytes_Crypt = SV_PAKETGROSSE;
#ifndef HCORE
			vpstPakete_Crypt[ulPaket]->vbDaten = ((FnCoreEncrypt*)vbProgInternA)[FN_COREENCRYPT](vmSpeicher, bit128Core_Client, ((STPaket*)vlstPaket_Plain->Element(pvIterator))->vbDaten, ulBytes_Crypt);
#else
			vpstPakete_Crypt[ulPaket]->vbDaten = AES_CBC_Encrypt(vmSpeicher, ((STPaket*)vlstPaket_Plain->Element(pvIterator))->vbDaten, ulBytes_Crypt,
																													 ap16AES_CryptKeys->bit128Vector, ap16AES_CryptKeys->uc256EncryptKey);
#endif
			VMFrei(vmSpeicher, ((STPaket*)vlstPaket_Plain->Element(pvIterator))->vbDaten);
			vlstPaket_Plain->DeleteFirstElement(pvIterator, true);
			ulPaket++;
		}

		if(usRest > 0){
			for(ULONG ulx = usRest; ulx < SV_PAKETGROSSE; ulx++) vbSende_Plain[ulx] = (char)ZufallZahl(0, 255);
#ifndef _64bit
			vpstPakete_Crypt[ulPaket] = (STPaket*)VMBlockS(vmSpeicher, 8);
#else
			vpstPakete_Crypt[ulPaket] = (STPaket*)VMBlockS(vmSpeicher, 12);
#endif
			vpstPakete_Crypt[ulPaket]->ulNummer = ulDatenPakete;
			ulBytes_Crypt = SV_PAKETGROSSE;
#ifndef HCORE
			vpstPakete_Crypt[ulPaket]->vbDaten = ((FnCoreEncrypt*)vbProgInternA)[FN_COREENCRYPT](vmSpeicher, bit128Core_Client, vbSende_Plain, ulBytes_Crypt);
#else
			vpstPakete_Crypt[ulPaket]->vbDaten = AES_CBC_Encrypt(vmSpeicher, vbSende_Plain, ulBytes_Crypt,
																													 ap16AES_CryptKeys->bit128Vector, ap16AES_CryptKeys->uc256EncryptKey);
#endif
			ulPaket++;
		}
		VMFreiV(vlstPaket_Plain); vlstPaket_Plain = nullptr;

		ULONG ulTemp, ulTempNr1, ulTempNr2, ulPakete = ulPaket;
#ifndef _64bit
		PULONG vulPakete = (PULONG)VMBlock(vmSpeicher, ulPakete * 4);
#else
		PULONG vulPakete = (PULONG)VMBlock(vmSpeicher, ulPakete * 8);
#endif
		for(ulPaket = 0; ulPaket < ulPakete; ulPaket++) vulPakete[ulPaket] = ulPaket;

		for(ulPaket = 0; ulPaket <= ulDatenPakete / 2; ulPaket++){
			ulTempNr1 = ZufallZahl(0, ulDatenPakete - 1);
			ulTempNr2 = ZufallZahl(0, ulDatenPakete - 1);
			ulTemp = vulPakete[ulTempNr1];
			vulPakete[ulTempNr1] = vulPakete[ulTempNr2];
			vulPakete[ulTempNr2] = ulTemp;
		}

		wsaBuffer.len = SV_PAKETGROSSECRYPT + 4; 
		WSABUF wsaSyncron; wsaSyncron.len = 1; char c1Syncron[1]; wsaSyncron.buf = c1Syncron;
		if(pstTransferData){
			pstTransferData->pfnVisible(pstTransferData, ulPakete);
			for(ulPaket = 0; ulPaket < ulPakete; ulPaket++){
				TryEnterCriticalSection(&pstTransferData->csAbbruch);
				if(pstTransferData->bAbbruch){ LeaveCriticalSection(&pstTransferData->csAbbruch); closesocket(scSocket); break; }
				LeaveCriticalSection(&pstTransferData->csAbbruch);
				SendePaket(vpstPakete_Crypt[vulPakete[ulPaket]], wsaBuffer);
				pstTransferData->pfnPosition(ulPaket);
				//Sleep(10);
				WSAEmpfangen_Overlapped(wsaSyncron);
			}
			pstTransferData->pfnUnvisible();
		}
		else{
			for(ulPaket = 0; ulPaket < ulPakete; ulPaket++){
				SendePaket(vpstPakete_Crypt[vulPakete[ulPaket]], wsaBuffer);
				WSAEmpfangen_Overlapped(wsaSyncron);
			}
		}

		for(ulPaket = 0; ulPaket < ulPakete; ulPaket++){ VMFrei(vmSpeicher, vpstPakete_Crypt[ulPaket]->vbDaten); VMFrei(vmSpeicher, vpstPakete_Crypt[ulPaket]); }
		VMFrei(vmSpeicher, vpstPakete_Crypt); vpstPakete_Crypt = nullptr;
		VMFrei(vmSpeicher, vulPakete);
	}
	else if(ulBytes){
		wsaBuffer.len = ulBytes;
#ifndef HCORE
		VMBLOCK vbDaten = ((FnCoreEncrypt*)vbProgInternA)[FN_COREENCRYPT](vmSpeicher, bit128Core_Client, vbSende_Plain, wsaBuffer.len);
#else
		VMBLOCK vbDaten = AES_CBC_Encrypt(vmSpeicher, vbSende_Plain, wsaBuffer.len, ap16AES_CryptKeys->bit128Vector, ap16AES_CryptKeys->uc256EncryptKey);
#endif
		MemCopy(wsaBuffer.buf, vbDaten, wsaBuffer.len);
		WSASenden_Overlapped(wsaBuffer);
		VMFrei(vmSpeicher, vbDaten);
	}
	else{
		wsaBuffer.len = BY_BIT128; ZeroMem(vbSende_Plain, BY_BIT128);
#ifndef HCORE
		VMBLOCK vbDaten = ((FnCoreEncrypt*)vbProgInternA)[FN_COREENCRYPT](vmSpeicher, bit128Core_Client, vbSende_Plain, wsaBuffer.len);
#else
		VMBLOCK vbDaten = AES_CBC_Encrypt(vmSpeicher, vbSende_Plain, wsaBuffer.len, ap16AES_CryptKeys->bit128Vector, ap16AES_CryptKeys->uc256EncryptKey);
#endif
		MemCopy(wsaBuffer.buf, vbDaten, wsaBuffer.len);
		WSASenden_Overlapped(wsaBuffer);
		VMFrei(vmSpeicher, vbDaten);
	}
	VMFrei(vmSpeicher, vbSende_Plain); vbSende_Plain = nullptr;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall  COProtokoll::SendePaket(STPaket* pstPaket, WSABUF& wsaBuffer)
{
	MemCopy(wsaBuffer.buf, pstPaket->vbDaten, SV_PAKETGROSSECRYPT);
	MemCopy(&wsaBuffer.buf[SV_PAKETGROSSECRYPT], &pstPaket->ulNummer, BY_ULONG);
	Codiere(true, &wsaBuffer.buf[SV_PAKETGROSSE], 20);
	WSASenden_Overlapped(wsaBuffer);
}
//-------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall COProtokoll::EmpfangeSendung(void)
{ 
	WSABUF wsaBuffer; char cWSABuffer[SV_PAKETGROSSECRYPT + 4]; wsaBuffer.buf = cWSABuffer;

	if(ulBytes > SV_PAKETGROSSE){
		ulDatenPakete = ulBytes / SV_PAKETGROSSE; if(ulBytes % SV_PAKETGROSSE) ulDatenPakete++;

#ifndef _64bit
		vpstPakete_Crypt = (STPaket**)VMBlock(vmSpeicher, ulDatenPakete * 4);
		VMBLOCK* vpEmpfangPuffer = (VMBLOCK*)VMBlock(vmSpeicher, ulDatenPakete * 4);
#else
		vpstPakete_Crypt = (STPaket**)VMBlock(vmSpeicher, ulDatenPakete * 8);
		VMBLOCK* vpEmpfangPuffer = (VMBLOCK*)VMBlock(vmSpeicher, ulDatenPakete * 8);
#endif

	  ULONG ulPaket; 
		for(ulPaket = 0; ulPaket < ulDatenPakete; ulPaket++){
			vpEmpfangPuffer[ulPaket] = VMBlockS(vmSpeicher, SV_PAKETGROSSECRYPT + 4);
			vpstPakete_Crypt[ulPaket] = nullptr;
		}

		wsaBuffer.len = SV_PAKETGROSSECRYPT + 4;
		char c1Syncron[1]; WSABUF wsaSyncron; wsaSyncron.len = 1; wsaSyncron.buf = c1Syncron;
		if(pstTransferData){
			pstTransferData->pfnVisible(pstTransferData, ulDatenPakete);
			for(ulPaket = 0; ulPaket < ulDatenPakete; ulPaket++){
				TryEnterCriticalSection(&pstTransferData->csAbbruch);
				if(pstTransferData->bAbbruch){ LeaveCriticalSection(&pstTransferData->csAbbruch); closesocket(scSocket); break; }
				LeaveCriticalSection(&pstTransferData->csAbbruch);
				WSAEmpfangen_Overlapped(wsaBuffer);
				MemCopy(vpEmpfangPuffer[ulPaket], wsaBuffer.buf, wsaBuffer.len);
				pstTransferData->pfnPosition(ulPaket);
				//Sleep(1);
				WSASenden_Overlapped(wsaSyncron);
			}
			pstTransferData->pfnUnvisible();

			TryEnterCriticalSection(&pstTransferData->csAbbruch);
			if(!pstTransferData->bAbbruch){
				LeaveCriticalSection(&pstTransferData->csAbbruch);
				for(ulPaket = 0; ulPaket < ulDatenPakete; ulPaket++){
					EmpfangePaket(vpEmpfangPuffer[ulPaket]);
					VMFrei(vmSpeicher, vpEmpfangPuffer[ulPaket]);
				}
			}
			else{
				LeaveCriticalSection(&pstTransferData->csAbbruch);
				ulDatenPakete = ulPaket + 1;
				for(ulPaket = 0; ulPaket < ulDatenPakete; ulPaket++) VMFrei(vmSpeicher, vpEmpfangPuffer[ulPaket]);
			}
		}
		else{
			for(ulPaket = 0; ulPaket < ulDatenPakete; ulPaket++){
				if(WSAEmpfangen_Overlapped(wsaBuffer) == WSAECONNABORTED){ ucInfo = PF_ABBRUCH; ulDatenPakete = ulPaket + 1; break;	}
				MemCopy(vpEmpfangPuffer[ulPaket], wsaBuffer.buf, wsaBuffer.len);
				WSASenden_Overlapped(wsaSyncron);
			}

			if(!ucInfo){
				for(ulPaket = 0; ulPaket < ulDatenPakete; ulPaket++){
					EmpfangePaket(vpEmpfangPuffer[ulPaket]);
					VMFrei(vmSpeicher, vpEmpfangPuffer[ulPaket]);
				}
			}
			else{
				for(ulPaket = 0; ulPaket < ulDatenPakete; ulPaket++){
					VMFrei(vmSpeicher, vpEmpfangPuffer[ulPaket]);
				}
			}
		}
		VMFrei(vmSpeicher, vpEmpfangPuffer);
	}
	else{	wsaBuffer.len = ulBytes;
		if(!WSAEmpfangen_Overlapped(wsaBuffer)){
#ifndef HCORE
			vbEmpfang_Decypt = ((FnCoreDecrypt*)vbProgInternA)[FN_COREDECRYPT](vmSpeicher, bit128Core_Client, wsaBuffer.buf, wsaBuffer.len);
#else
			vbEmpfang_Decypt = AES_CBC_Decrypt(vmSpeicher, wsaBuffer.buf, wsaBuffer.len, ap16AES_CryptKeys->bit128Vector, ap16AES_CryptKeys->uc256DecryptKey);
#endif
			if(!wsaBuffer.len || !vbEmpfang_Decypt){ ucInfo = 211; ulBytes = 1; }
			else ulBytes = wsaBuffer.len;
		}
		else{ ucInfo = 209; ulBytes = 1; }
	}
	ulPosition = 0;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall COProtokoll::EmpfangePaket(VMBLOCK& vbDaten_Crypt)
{
#ifndef _64bit
	STPaket* vstPaket = (STPaket*)VMBlockS(vmSpeicher, 8);
#else
	STPaket* vstPaket = (STPaket*)VMBlockS(vmSpeicher, 12);
#endif
	Codiere(false, &vbDaten_Crypt[SV_PAKETGROSSE], 20);
	MemCopy(&vstPaket->ulNummer, &vbDaten_Crypt[SV_PAKETGROSSECRYPT], BY_ULONG);
	ULONG ulBytes_Crypt = SV_PAKETGROSSECRYPT;
#ifndef HCORE
	vstPaket->vbDaten = ((FnCoreDecrypt*)vbProgInternA)[FN_COREDECRYPT](vmSpeicher, bit128Core_Client, vbDaten_Crypt, ulBytes_Crypt);
#else
	vstPaket->vbDaten = AES_CBC_Decrypt(vmSpeicher, vbDaten_Crypt, ulBytes_Crypt, ap16AES_CryptKeys->bit128Vector, ap16AES_CryptKeys->uc256DecryptKey);
#endif
	vpstPakete_Crypt[vstPaket->ulNummer] = vstPaket;
}
//-------------------------------------------------------------------------------------------------------------------------------------------
DWORD __vectorcall COProtokoll::WSAEmpfangen_Overlapped(WSABUF& wsaBuffer)
{
	DWORD dwWSALastError = 0, dwBytes_Transfer = 0, dwFlags = 0;
	WSAOVERLAPPED stWSAOverlapped = {0}; stWSAOverlapped.hEvent = WSACreateEvent();
	if((WSARecv(scSocket, &wsaBuffer, 1, &dwBytes_Transfer, &dwFlags, &stWSAOverlapped, NULL))){
		dwWSALastError = WSAGetLastError();
		if(dwWSALastError == WSA_IO_PENDING){
			if(!WSAWaitForMultipleEvents(1, &stWSAOverlapped.hEvent, FALSE, INFINITE, FALSE)){
				WSAResetEvent(stWSAOverlapped.hEvent);
				if(WSAGetOverlappedResult(scSocket, &stWSAOverlapped, &dwBytes_Transfer, FALSE, &dwFlags))	dwWSALastError = 0;
				else dwWSALastError = WSAGetLastError();
			}
			else dwWSALastError = WSAGetLastError();
		}
	}
	wsaBuffer.len = dwBytes_Transfer;
	WSACloseEvent(stWSAOverlapped.hEvent);
	return dwWSALastError;
}
//------------------------------------------------------------------------------------------------------------------------------------------
DWORD __vectorcall COProtokoll::WSASenden_Overlapped(WSABUF& wsaBuffer)
{
	DWORD dwWSALastError = 0, dwBytes_Transfer = 0, dwFlags = 0;
	WSAOVERLAPPED stWSAOverlapped = { 0 }; stWSAOverlapped.hEvent = WSACreateEvent();
	if(WSASend(scSocket, &wsaBuffer, 1, &dwBytes_Transfer, dwFlags, &stWSAOverlapped, NULL)){
		dwWSALastError = WSAGetLastError();
		if(dwWSALastError == WSA_IO_PENDING){
			if(!WSAWaitForMultipleEvents(1, &stWSAOverlapped.hEvent, FALSE, INFINITE, FALSE)){
				WSAResetEvent(stWSAOverlapped.hEvent);
				if(WSAGetOverlappedResult(scSocket, &stWSAOverlapped, &dwBytes_Transfer, FALSE, &dwFlags)) dwWSALastError = 0;
				else dwWSALastError = WSAGetLastError();
			}
			else dwWSALastError = WSAGetLastError();
		}
	}
	WSACloseEvent(stWSAOverlapped.hEvent);
	return dwWSALastError;
}
//------------------------------------------------------------------------------------------------------------------------------------------
#ifndef HCORE
VMBLOCK vbProgInternA = nullptr;
__declspec(dllimport) VMBLOCK vbProgIntern;
void __vectorcall Cryptography(void)
{
	vbProgInternA = VMBlock(BY_PROGINTERN);
	MemCopy(vbProgInternA, vbProgIntern, BY_PROGINTERN);
	RotIntern(vbProgInternA, false);
}
#endif