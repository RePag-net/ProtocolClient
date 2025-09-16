/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: OProtocoll.h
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
//------------------------------------------------------------------------------------------------------------------------------------------
typedef struct STPaket
{
	VMBLOCK vbDaten;
	ULONG ulNummer;
} STPaket;
//------------------------------------------------------------------------------------------------------------------------------------------
class COProtokoll
{
private:
	inline void __vectorcall SendePaket(STPaket* pstPaket, WSABUF& saBuffer);
	inline void __vectorcall EmpfangePaket(VMBLOCK& vbDaten_Crypt);
	ULONG ulDatenPakete;

protected:      
	VMEMORY vmSpeicher;
	VMBLOCK vbSende_Plain;
	COList* vlstPaket_Plain;
  unsigned long ulPosition;
  unsigned long ulPaket;
  VMBLOCK vbEmpfang_Decypt;
  STPaket** vpstPakete_Crypt;
	void __vectorcall SendeSendung(void);
  void __vectorcall EmpfangeSendung(void);
	DWORD __vectorcall WSASenden_Overlapped(WSABUF& wsaBuffer);
	DWORD __vectorcall WSAEmpfangen_Overlapped(WSABUF& wsaBuffer);
  VMBLOCK __vectorcall Codiere(bool bVerschlusseln, void* pvDaten, unsigned short usMenge);

public:
	void __vectorcall COProtokollV(VMEMORY vmSpeicherA);
	VMEMORY __vectorcall COFreiV(void);
	void __vectorcall Lese(void* pvDaten, unsigned long ulByte);
	void __vectorcall Schreibe(void* pvDaten, unsigned long ulByte);
	void __vectorcall LeseStringA(COStringA* pasStringA, unsigned char ucFeldtyp);
	void __vectorcall SchreibeStringA(COStringA* pasStringA, unsigned char ucFeldtyp);
	void __vectorcall LeseKomma4(COComma4* pk4Zahl);
	void __vectorcall SchreibeKomma4(COComma4* pk4Zahl);
	void __vectorcall LeseKomma4_80(COComma4_80* pk4gZahl);
	void __vectorcall SchreibeKomma4_80(COComma4_80* pk4gZahl);
	void __vectorcall LeseZeit(COTime* pzZeit);
	void __vectorcall SchreibeZeit(COTime* pzZeit);
  void __vectorcall LeseStream(COStream* psmDaten);
	void __vectorcall SchreibeStream(COStream* psmDaten);
	BIT128 bit128Core_Client;
	BIT128 bit128Sitzung;
	STSchlussel_Klein stSchlussel_Klein;
	STAES_CryptKeys* ap16AES_CryptKeys;
	STTransferData* pstTransferData;
	SOCKET scSocket;
	unsigned long ulBytes; 
	unsigned char ucInfo;

};
//------------------------------------------------------------------------------------------------------------------------------------------
extern VMBLOCK vbProgInternA;
void __vectorcall Cryptography(void);