// OpenVPN 3 Core does not read PKCS#12 bundles. A <pkcs12> block in the profile
// is turned into PEM blocks here, in memory, before the core sees it.
#pragma once

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include <memory>
#include <sstream>
#include <string>
#include <vector>

enum class Pkcs12
{
    ok, // also: the profile has no bundle
    wrong_passphrase,
    unreadable, // damaged, or encrypted in a way this OpenSSL cannot read
};

namespace pkcs12_detail {

template <typename T, void (*Free)(T *)>
struct Deleter
{
    void operator()(T *p) const
    {
        Free(p);
    }
};
inline void free_bio(BIO *bio)
{
    BIO_free(bio);
}
inline void free_stack(STACK_OF(X509) *stack)
{
    sk_X509_pop_free(stack, X509_free);
}
inline void unload(OSSL_PROVIDER *provider)
{
    OSSL_PROVIDER_unload(provider);
}

inline std::string trimmed(const std::string &line)
{
    const auto first = line.find_first_not_of(" \t\r");
    if (first == std::string::npos)
        return "";
    return line.substr(first, line.find_last_not_of(" \t\r") - first + 1);
}

// Append what `write` puts into a memory BIO.
template <typename Write>
bool pem(std::string &out, Write write)
{
    const std::unique_ptr<BIO, Deleter<BIO, free_bio>> bio(BIO_new(BIO_s_mem()));
    if (!bio || write(bio.get()) != 1)
        return false;
    char *data = nullptr;
    const long length = BIO_get_mem_data(bio.get(), &data);
    out.append(data, static_cast<size_t>(length));
    return true;
}

} // namespace pkcs12_detail

// The bundle's certificate and key become <cert> and <key>. Its other
// certificates become <ca> if the profile has none, and else help to build the
// chain (<extra-certs>), as in OpenVPN 2.
inline Pkcs12 expand_pkcs12(std::string &config, const std::string &passphrase)
{
    using namespace pkcs12_detail;

    std::string rest, base64, extra;
    bool inside = false, found = false, has_ca = false, has_extra = false;
    std::istringstream lines(config);
    for (std::string line; std::getline(lines, line);)
    {
        const std::string tag = trimmed(line);
        if (inside)
        {
            if (tag == "</pkcs12>")
                inside = false;
            else
                base64 += tag;
        }
        else if (tag == "<pkcs12>")
        {
            if (found)
                return Pkcs12::unreadable;
            inside = found = true;
        }
        else if (tag == "</extra-certs>")
        {
            has_extra = true; // its place is found again below
            rest += line + '\n';
        }
        else
        {
            has_ca = has_ca || tag == "<ca>";
            rest += line + '\n';
        }
    }
    if (!found)
        return Pkcs12::ok;
    if (inside || base64.empty() || base64.size() % 4 != 0 || base64.size() > (size_t{1} << 20))
        return Pkcs12::unreadable;

    std::vector<unsigned char> der(base64.size() / 4 * 3);
    const int length = EVP_DecodeBlock(der.data(),
                                       reinterpret_cast<const unsigned char *>(base64.data()),
                                       static_cast<int>(base64.size()));
    if (length <= 0)
        return Pkcs12::unreadable;
    const unsigned char *start = der.data();
    const std::unique_ptr<PKCS12, Deleter<PKCS12, PKCS12_free>> bundle(d2i_PKCS12(nullptr, &start, length));
    if (!bundle)
        return Pkcs12::unreadable;
    // An empty passphrase can be stored in two ways.
    if (PKCS12_mac_present(bundle.get())
        && PKCS12_verify_mac(bundle.get(), passphrase.c_str(), -1) != 1
        && !(passphrase.empty() && PKCS12_verify_mac(bundle.get(), nullptr, 0) == 1))
        return Pkcs12::wrong_passphrase;

    // Older bundles use RC2. Its provider is loaded only while the bundle is
    // read, so it has no part in the connection. Where there is none, such a
    // bundle cannot be read.
    const std::unique_ptr<OSSL_PROVIDER, Deleter<OSSL_PROVIDER, unload>> legacy(
        OSSL_PROVIDER_try_load(nullptr, "legacy", 1));
    EVP_PKEY *raw_key = nullptr;
    X509 *raw_cert = nullptr;
    STACK_OF(X509) *raw_others = nullptr;
    if (PKCS12_parse(bundle.get(), passphrase.c_str(), &raw_key, &raw_cert, &raw_others) != 1)
        return Pkcs12::unreadable;
    const std::unique_ptr<EVP_PKEY, Deleter<EVP_PKEY, EVP_PKEY_free>> key(raw_key);
    const std::unique_ptr<X509, Deleter<X509, X509_free>> cert(raw_cert);
    const std::unique_ptr<STACK_OF(X509), Deleter<STACK_OF(X509), free_stack>> others(raw_others);
    if (!key || !cert)
        return Pkcs12::unreadable;

    for (int i = 0; others && i < sk_X509_num(others.get()); ++i)
    {
        if (!pem(extra, [&](BIO *bio)
                 { return PEM_write_bio_X509(bio, sk_X509_value(others.get(), i)); }))
            return Pkcs12::unreadable;
    }
    std::string added = "<cert>\n";
    if (!pem(added, [&](BIO *bio)
             { return PEM_write_bio_X509(bio, cert.get()); }))
        return Pkcs12::unreadable;
    added += "</cert>\n<key>\n";
    if (!pem(added, [&](BIO *bio)
             { return PEM_write_bio_PrivateKey(bio, key.get(), nullptr, nullptr, 0, nullptr, nullptr); }))
        return Pkcs12::unreadable;
    added += "</key>\n";
    if (!extra.empty())
    {
        if (!has_ca)
            added += "<ca>\n" + extra + "</ca>\n";
        else if (has_extra)
            rest.insert(rest.find("</extra-certs>"), extra);
        else
            added += "<extra-certs>\n" + extra + "</extra-certs>\n";
    }
    config = rest + added;
    return Pkcs12::ok;
}
