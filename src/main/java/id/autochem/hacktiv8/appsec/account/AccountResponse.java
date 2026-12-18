package id.autochem.hacktiv8.appsec.account;

/**
 * Created by IntelliJ IDEA.
 * Project : accounting-appsec-service
 * User: hendisantika
 * Email: hendisantika@gmail.com
 * Telegram : @hendisantika34
 * Link : s.id/hendisantika
 * Date: 18/12/26
 * Time: 14.18
 */
public record AccountResponse(Long id, String code, String name, AccountType type, boolean active) {

    static AccountResponse from(Account a) {
        return new AccountResponse(a.getId(), a.getCode(), a.getName(), a.getType(), a.isActive());
    }
}
